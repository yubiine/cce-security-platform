import glob
import json
import os
import re
import stat
import subprocess
from datetime import datetime


def run_cmd(cmd):
    """명령어 실행 헬퍼: (returncode, stdout, stderr) 반환"""
    try:
        res = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=5
        )
        return res.returncode, res.stdout.strip(), res.stderr.strip()
    except Exception as e:
        return -1, "", str(e)


def read_active_lines(filepath):
    """주석(#)과 빈 줄을 제외한 실제 유효 설정 줄만 반환"""
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        return [
            line.strip()
            for line in f
            if line.strip() and not line.strip().startswith("#")
        ]


def check_file_perm(filepath, expected_owner="root", max_mode=0o644):
    """파일 소유자 및 권한 공통 점검 (파일 미존재 / 권한 부족 / 실행 오류 명확히 구분)"""
    if not os.path.exists(filepath):
        return "해당없음", f"{filepath} 파일 미존재"
    try:
        st = os.stat(filepath)
        mode = stat.S_IMODE(st.st_mode)
        uid = st.st_uid
        is_owner_ok = (uid == 0) if expected_owner == "root" else True
        is_mode_ok = (mode <= max_mode) and ((mode & 0o002) == 0)

        perm_str = f"UID={uid}, 권한={oct(mode)}"
        if is_owner_ok and is_mode_ok:
            return "양호", perm_str
        return "취약", f"{perm_str} (기준: {expected_owner}, {oct(max_mode)} 이하)"
    except PermissionError:
        return "점검오류", f"{filepath} 접근 권한 부족 (PermissionError)"
    except Exception as e:
        return "점검오류", f"{filepath} 조회 명령 실패: {str(e)}"


def make_item(
    item_id,
    official_cce,
    ref_cce,
    category,
    title,
    status,
    severity,
    current_val,
    standard_val,
    evidence,
):
    return {
        "item_id": item_id,
        "official_cce_id": official_cce,
        "reference_cce_id": ref_cce,
        "category": category,
        "title": title,
        "status": status,  # 양호 / 취약 / 수동확인필요 / 해당없음 / 점검오류
        "severity": severity,  # 3(상), 2(중), 1(하)
        "current_value": current_val,
        "standard_value": standard_val,
        "evidence": evidence,
    }


def parse_sshd_effective_prl(main_conf="/etc/ssh/sshd_config"):
    """
    OpenSSH 설정 우선순위(First-match-wins) 및 Include 지시어를 재귀 파싱하여
    (상태, 상세메시지) 반환
    """
    if not os.path.exists(main_conf):
        return "해당없음", f"{main_conf} 파일 미존재 (SSH 서버 미설치)"

    visited = set()
    perm_errors = []

    def _scan_file(filepath):
        real_p = os.path.realpath(filepath)
        if real_p in visited:
            return None
        visited.add(real_p)

        try:
            lines = read_active_lines(filepath)
        except PermissionError:
            perm_errors.append(filepath)
            return None
        except Exception:
            return None

        for line in lines:
            # Match 블록 이후는 조건부 설정이므로 전역 기본값 판단 중단
            if re.match(r"^Match\b", line, re.I):
                break

            # Include 지시어 처리 (와일드카드 및 알파벳 정렬 순서 적용)
            m_inc = re.match(r"^Include\s+(.+)$", line, re.I)
            if m_inc:
                patterns = m_inc.group(1).split()
                for pat in patterns:
                    if not os.path.isabs(pat):
                        pat = os.path.join("/etc/ssh", pat)
                    for inc_file in sorted(glob.glob(pat)):
                        if os.path.isfile(inc_file):
                            found = _scan_file(inc_file)
                            if found is not None:
                                return found
                continue

            # PermitRootLogin 최초 매칭 값 반환 (OpenSSH First-match-wins)
            m_prl = re.match(r"^PermitRootLogin\s+(\S+)", line, re.I)
            if m_prl:
                return (m_prl.group(1).lower(), filepath)

        return None

    result = _scan_file(main_conf)
    if result is not None:
        val, src_file = result
        if val == "no":
            return "양호", f"설정 확인({src_file}): PermitRootLogin no"
        return "취약", f"설정 확인({src_file}): PermitRootLogin {val} (기준: no)"

    if perm_errors:
        return (
            "점검오류",
            f"sshd -T 실패(no hostkeys) 및 Include 하위 파일 접근 권한 부족: {', '.join(perm_errors)}",
        )

    return (
        "수동확인필요",
        "sshd -T 실패(no hostkeys) 및 sshd_config/Include 내 명시적 PermitRootLogin 미확인 (실효값 수동확인 필요)",
    )


def scan_all():
    results = []

    # ---------------------------------------------------------
    # 1. U-01: root 계정 원격 접속 제한 (Include 및 설정 우선순위 반영)
    # ---------------------------------------------------------
    rc, out, err = run_cmd("sshd -T 2>&1 | grep -i '^permitrootlogin'")
    if rc == 0 and out and "permitrootlogin" in out.lower():
        val = out.split()[-1].lower()
        if val == "no":
            status, cur = "양호", "sshd -T 실효값: PermitRootLogin no"
        else:
            status, cur = "취약", f"sshd -T 실효값: PermitRootLogin {val} (기준: no)"
    else:
        status, cur = parse_sshd_effective_prl("/etc/ssh/sshd_config")

    results.append(
        make_item(
            "U-01",
            None,
            "CCE-27285-2",
            "계정 관리",
            "root 계정 원격 접속 제한",
            status,
            3,
            cur,
            "PermitRootLogin no",
            "sshd -T / /etc/ssh/sshd_config (+Include)",
        )
    )

    # ---------------------------------------------------------
    # 2. U-02: 패스워드 복잡성 설정 (minlen>=8 및 문자군 옵션 실제 확인)
    # ---------------------------------------------------------
    pwq_conf = "/etc/security/pwquality.conf"
    pam_pw = "/etc/pam.d/common-password"
    if not os.path.exists(pwq_conf) and not os.path.exists(pam_pw):
        u02_st, u02_cur = "해당없음", "pwquality.conf 및 common-password 파일 미존재"
    else:
        try:
            opts = {}
            if os.path.exists(pwq_conf):
                for line in read_active_lines(pwq_conf):
                    if "=" in line:
                        k, v = [x.strip() for x in line.split("=", 1)]
                        if v.lstrip("-").isdigit():
                            opts[k.lower()] = int(v)

            if os.path.exists(pam_pw):
                for line in read_active_lines(pam_pw):
                    if "pam_pwquality.so" in line:
                        for k, v in re.findall(
                            r"(minlen|lcredit|ucredit|dcredit|ocredit)=(-?\d+)", line
                        ):
                            opts[k.lower()] = int(v)

            minlen = opts.get("minlen", 0)
            has_credits = any(
                opts.get(c, 0) < 0 for c in ("lcredit", "ucredit", "dcredit", "ocredit")
            )
            if minlen >= 8 and has_credits:
                u02_st = "양호"
                u02_cur = f"복잡성 옵션 적용됨 (minlen={minlen}, 문자군 제약={opts})"
            elif opts:
                u02_st = "취약"
                u02_cur = f"복잡성 기준 미달 (현재 옵션: {opts})"
            else:
                u02_st = "취약"
                u02_cur = "pam_pwquality 복잡성 세부 옵션(minlen>=8, credit<0) 미설정"
        except PermissionError:
            u02_st, u02_cur = "점검오류", "패스워드 정책 파일 접근 권한 부족"
        except Exception as e:
            u02_st, u02_cur = "점검오류", f"패스워드 정책 조회 실패: {str(e)}"

    results.append(
        make_item(
            "U-02",
            None,
            "CCE-27012-0",
            "계정 관리",
            "패스워드 복잡성 설정",
            u02_st,
            3,
            u02_cur,
            "최소 길이 8자리 이상, 영문/숫자/특수문자 조합(credit<0)",
            "/etc/security/pwquality.conf, /etc/pam.d/common-password",
        )
    )

    # ---------------------------------------------------------
    # 3. U-03: 계정 잠금 임계값 설정 (주석 제외 유효 라인만 검사)
    # ---------------------------------------------------------
    common_auth = "/etc/pam.d/common-auth"
    if not os.path.exists(common_auth):
        u03_st, u03_cur = "해당없음", f"{common_auth} 파일 미존재"
    else:
        try:
            active_auth = read_active_lines(common_auth)
            matched = None
            for line in active_auth:
                m = re.search(r"(pam_faillock\.so|pam_tally2\.so).*?deny=(\d+)", line)
                if m:
                    matched = (m.group(1), int(m.group(2)))
                    break
            if matched and matched[1] <= 5:
                u03_st, u03_cur = "양호", f"유효 설정 확인: {matched[0]} deny={matched[1]}"
            elif matched:
                u03_st, u03_cur = (
                    "취약",
                    f"임계값 초과 설정: {matched[0]} deny={matched[1]} (기준: 5회 이하)",
                )
            else:
                u03_st, u03_cur = "취약", "유효한 로그인 실패 임계값(deny<=5) 설정 없음"
        except PermissionError:
            u03_st, u03_cur = "점검오류", f"{common_auth} 접근 권한 부족"
        except Exception as e:
            u03_st, u03_cur = "점검오류", f"PAM 설정 조회 실패: {str(e)}"

    results.append(
        make_item(
            "U-03",
            None,
            "CCE-27051-8",
            "계정 관리",
            "계정 잠금 임계값 설정",
            u03_st,
            3,
            u03_cur,
            "로그인 실패 5회 이하 시 계정 잠금",
            common_auth,
        )
    )

    # ---------------------------------------------------------
    # 4 & 5. U-47(최대 사용기간) & U-48(최소 사용기간)
    # login.defs + 기존 계정(/etc/shadow) 각각의 위반 및 권한 부족 분리 처리
    # ---------------------------------------------------------
    login_defs = "/etc/login.defs"
    max_days, min_days = None, None
    login_status_err = None

    if not os.path.exists(login_defs):
        login_status_err = ("해당없음", f"{login_defs} 파일 미존재")
    else:
        try:
            for line in read_active_lines(login_defs):
                m_max = re.match(r"^PASS_MAX_DAYS\s+(\d+)", line)
                if m_max:
                    max_days = int(m_max.group(1))
                m_min = re.match(r"^PASS_MIN_DAYS\s+(\d+)", line)
                if m_min:
                    min_days = int(m_min.group(1))
        except PermissionError:
            login_status_err = ("점검오류", f"{login_defs} 접근 권한 부족")
        except Exception as e:
            login_status_err = ("점검오류", f"{login_defs} 조회 실패: {str(e)}")

    shadow_perm_denied = False
    shadow_read_err = None
    user_max_violate = []
    user_min_violate = []

    if os.path.exists("/etc/shadow"):
        try:
            with open("/etc/shadow", "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    parts = line.strip().split(":")
                    if len(parts) >= 6 and parts[1] not in ("*", "!", "!!", "x", ""):
                        uname = parts[0]
                        u_min = int(parts[3]) if parts[3].isdigit() else 0
                        u_max = int(parts[4]) if parts[4].isdigit() else 99999
                        if u_max > 90:
                            user_max_violate.append(f"{uname}({u_max}일)")
                        if u_min < 1:
                            user_min_violate.append(f"{uname}({u_min}일)")
        except PermissionError:
            shadow_perm_denied = True
        except Exception as e:
            shadow_read_err = str(e)

    # U-47 판정 (/etc/shadow 권한 부족 시 취약 확정 금지 -> 수동확인필요)
    if login_status_err:
        u47_st, u47_cur = login_status_err
    elif max_days is None or max_days > 90:
        u47_st = "취약"
        u47_cur = f"login.defs PASS_MAX_DAYS={max_days}일 (기준: 90일 이하)"
    elif user_max_violate:
        u47_st = "취약"
        u47_cur = (
            f"login.defs 양호({max_days}일)하나 기존계정 초과: {','.join(user_max_violate)}"
        )
    elif shadow_perm_denied:
        u47_st = "수동확인필요"
        u47_cur = f"login.defs PASS_MAX_DAYS={max_days}일 양호 (기존계정 /etc/shadow 접근 권한 부족으로 수동확인 필요)"
    elif shadow_read_err:
        u47_st = "점검오류"
        u47_cur = f"/etc/shadow 조회 실패: {shadow_read_err}"
    else:
        u47_st = "양호"
        u47_cur = f"PASS_MAX_DAYS={max_days}일 및 기존 계정 모두 90일 이하"

    results.append(
        make_item(
            "U-47",
            None,
            "CCE-27051-8",
            "계정 관리",
            "패스워드 최대 사용기간 설정",
            u47_st,
            2,
            u47_cur,
            "90일 이하 설정 (신규 및 기존 계정 모두 적용)",
            "/etc/login.defs, /etc/shadow",
        )
    )

    # U-48 판정 (기존 계정별 최소 패스워드 사용기간 위반 확인 포함)
    if login_status_err:
        u48_st, u48_cur = login_status_err
    elif min_days is None or min_days < 1:
        u48_st = "취약"
        u48_cur = f"login.defs PASS_MIN_DAYS={min_days}일 (기준: 1일 이상)"
    elif user_min_violate:
        u48_st = "취약"
        u48_cur = f"login.defs 양호({min_days}일)하나 기존계정 최소기간 위반: {','.join(user_min_violate)}"
    elif shadow_perm_denied:
        u48_st = "수동확인필요"
        u48_cur = f"login.defs PASS_MIN_DAYS={min_days}일 양호 (기존계정 /etc/shadow 접근 권한 부족으로 수동확인 필요)"
    elif shadow_read_err:
        u48_st = "점검오류"
        u48_cur = f"/etc/shadow 조회 실패: {shadow_read_err}"
    else:
        u48_st = "양호"
        u48_cur = f"PASS_MIN_DAYS={min_days}일 및 기존 계정 모두 1일 이상"

    results.append(
        make_item(
            "U-48",
            None,
            "CCE-27051-8",
            "계정 관리",
            "패스워드 최소 사용기간 설정",
            u48_st,
            2,
            u48_cur,
            "1일 이상 설정 (신규 및 기존 계정 모두 적용)",
            "/etc/login.defs, /etc/shadow",
        )
    )

    # ---------------------------------------------------------
    # 6. U-05: root 홈, 패스 디렉터리 권한 및 패스 설정 (root PATH 기준)
    # ---------------------------------------------------------
    rc_p, root_path, err_p = run_cmd("sudo -n env 2>/dev/null | grep '^PATH='")
    if rc_p == 0 and root_path:
        path_val = root_path.split("=", 1)[-1].strip('"')
        has_dot = "." in path_val.split(":") or "::" in path_val
        u05_st = "취약" if has_dot else "양호"
        u05_cur = f"root 기준 PATH: {path_val}"
    else:
        cur_path = os.environ.get("PATH", "")
        if "." in cur_path.split(":") or "::" in cur_path:
            u05_st, u05_cur = "취약", f"PATH 내 '.' 포함 발견: {cur_path}"
        else:
            u05_st = "수동확인필요"
            u05_cur = (
                "root 계정 PATH 직접 조회 권한 부족 (sudo root 환경변수 수동확인 필요)"
            )

    results.append(
        make_item(
            "U-05",
            None,
            "CCE-26911-4",
            "파일 및 디렉터리",
            "root 홈, 패스 디렉터리 권한 및 패스 설정",
            u05_st,
            3,
            u05_cur,
            "root PATH 환경변수 내 '.' 또는 '::' 미포함",
            "root $PATH",
        )
    )

    # ---------------------------------------------------------
    # 7, 8, 9. 파일 소유자 및 권한 설정 (U-07, U-08, U-11)
    # ---------------------------------------------------------
    st7, cur7 = check_file_perm("/etc/passwd", "root", 0o644)
    results.append(
        make_item(
            "U-07",
            None,
            "CCE-26911-4",
            "파일 및 디렉터리",
            "/etc/passwd 파일 소유자 및 권한 설정",
            st7,
            3,
            cur7,
            "root 소유, 권한 644 이하",
            "/etc/passwd",
        )
    )

    st8, cur8 = check_file_perm("/etc/shadow", "root", 0o640)
    results.append(
        make_item(
            "U-08",
            None,
            "CCE-26911-4",
            "파일 및 디렉터리",
            "/etc/shadow 파일 소유자 및 권한 설정",
            st8,
            3,
            cur8,
            "root 소유, 권한 640 이하",
            "/etc/shadow",
        )
    )

    log_conf = (
        "/etc/rsyslog.conf"
        if os.path.exists("/etc/rsyslog.conf")
        else "/etc/syslog.conf"
    )
    st11, cur11 = check_file_perm(log_conf, "root", 0o640)
    results.append(
        make_item(
            "U-11",
            None,
            "CCE-26911-4",
            "파일 및 디렉터리",
            "/etc/(r)syslog.conf 파일 소유자 및 권한 설정",
            st11,
            3,
            cur11,
            "root 소유, 권한 640 이하",
            log_conf,
        )
    )

    # ---------------------------------------------------------
    # 10. U-18: 접속 IP 및 포트 제한 (실제 인바운드 차단 정책 확인)
    # ---------------------------------------------------------
    rc_ufw, ufw_out, ufw_err = run_cmd("ufw status verbose 2>&1")
    rc_nft, nft_out, _ = run_cmd("nft list ruleset 2>&1")
    rc_ipt, ipt_out, _ = run_cmd("iptables -L INPUT -n -v 2>&1")

    if rc_ufw == 0 and "Status: active" in ufw_out:
        has_deny = (
            "deny (incoming)" in ufw_out.lower()
            or "reject (incoming)" in ufw_out.lower()
        )
        has_rules = any(k in ufw_out for k in ("ALLOW IN", "DENY IN", "LIMIT IN"))
        if has_deny and has_rules:
            fw_st, fw_cur = (
                "양호",
                "UFW 활성 및 기본 인바운드 차단(deny incoming) + 포트/IP 접근통제 룰 적용됨",
            )
        else:
            fw_st, fw_cur = (
                "취약",
                "UFW 활성 상태이나 기본 인바운드 차단 정책 또는 세부 허용 규칙 미흡",
            )
    elif rc_ufw == 0 and "Status: inactive" in ufw_out:
        fw_st, fw_cur = "취약", "UFW 방화벽 비활성화(inactive)"
    elif rc_nft == 0 and (
        "policy drop" in nft_out.lower() or "policy reject" in nft_out.lower()
    ):
        fw_st, fw_cur = (
            "양호",
            "nftables 인바운드 기본 차단(policy drop/reject) 접근통제 정책 확인됨",
        )
    elif rc_ipt == 0 and (
        "Chain INPUT (policy DROP)" in ipt_out
        or "Chain INPUT (policy REJECT)" in ipt_out
    ):
        fw_st, fw_cur = (
            "양호",
            "iptables INPUT 기본 차단(DROP/REJECT) 접근통제 정책 확인됨",
        )
    elif (rc_nft == 0 and nft_out) or (rc_ipt == 0 and "Chain INPUT" in ipt_out):
        fw_st, fw_cur = (
            "취약",
            "방화벽 테이블은 존재하나 기본 인바운드 차단(DROP/REJECT) 통제 정책 미적용",
        )
    else:
        fw_st, fw_cur = (
            "점검오류",
            "방화벽(ufw/nftables/iptables) 정책 조회 권한 부족 (sudo 권한 필요)",
        )

    results.append(
        make_item(
            "U-18",
            None,
            "CCE-27311-6",
            "서비스 관리",
            "접속 IP 및 포트 제한 (방화벽)",
            fw_st,
            3,
            fw_cur,
            "방화벽 활성화 및 인바운드 기본 차단·허용 IP/포트 접근통제 적용",
            "ufw status verbose / nft list ruleset / iptables -L INPUT",
        )
    )

    # ---------------------------------------------------------
    # 11. U-19: Finger 서비스 비활성화
    # ---------------------------------------------------------
    rc_f, f_out, _ = run_cmd("systemctl is-active finger 2>/dev/null")
    if rc_f == 0 and f_out == "active":
        u19_st, u19_cur = "취약", "finger 서비스 실행 중(active)"
    elif os.path.exists("/usr/bin/finger") or os.path.exists("/usr/sbin/in.fingerd"):
        u19_st, u19_cur = "양호", "finger 바이너리 존재하나 데몬 비활성화됨"
    else:
        u19_st, u19_cur = "해당없음", "finger 서비스 미설치 (파일 미존재)"

    results.append(
        make_item(
            "U-19",
            None,
            "CCE-27355-3",
            "서비스 관리",
            "Finger 서비스 비활성화",
            u19_st,
            3,
            u19_cur,
            "Finger 서비스 중지 및 비활성화",
            "systemctl / binary check",
        )
    )

    # ---------------------------------------------------------
    # 12. U-20: Anonymous FTP 비활성화 (vsftpd 및 proftpd 분기 처리)
    # ---------------------------------------------------------
    vsftpd_conf = "/etc/vsftpd.conf"
    proftpd_conf = "/etc/proftpd/proftpd.conf"

    if not os.path.exists(vsftpd_conf) and not os.path.exists(proftpd_conf):
        u20_st, u20_cur = "해당없음", "FTP 데몬(vsftpd/proftpd) 설정 파일 미존재"
    elif os.path.exists(vsftpd_conf):
        try:
            active_v = read_active_lines(vsftpd_conf)
            if any(re.match(r"^anonymous_enable\s*=\s*NO$", l, re.I) for l in active_v):
                u20_st, u20_cur = "양호", "vsftpd: anonymous_enable=NO 설정됨"
            else:
                u20_st, u20_cur = "취약", "vsftpd: anonymous_enable=NO 미설정"
        except PermissionError:
            u20_st, u20_cur = "점검오류", f"{vsftpd_conf} 접근 권한 부족"
        except Exception as e:
            u20_st, u20_cur = "점검오류", f"{vsftpd_conf} 조회 실패: {str(e)}"
    else:
        try:
            with open(proftpd_conf, "r", encoding="utf-8", errors="ignore") as f:
                p_lines = [
                    l.strip()
                    for l in f
                    if l.strip() and not l.strip().startswith("#")
                ]
            has_anon = any(re.match(r"^<Anonymous\b", l, re.I) for l in p_lines)
            if not has_anon:
                u20_st, u20_cur = "양호", "proftpd: <Anonymous> 블록 비활성화됨"
            else:
                u20_st, u20_cur = "취약", "proftpd: <Anonymous> 익명 접속 블록 활성화됨"
        except PermissionError:
            u20_st, u20_cur = "점검오류", f"{proftpd_conf} 접근 권한 부족"
        except Exception as e:
            u20_st, u20_cur = "점검오류", f"{proftpd_conf} 조회 실패: {str(e)}"

    results.append(
        make_item(
            "U-20",
            None,
            "CCE-27456-9",
            "서비스 관리",
            "Anonymous FTP 비활성화",
            u20_st,
            3,
            u20_cur,
            "anonymous_enable=NO 설정 또는 FTP 미사용",
            "/etc/vsftpd.conf, /etc/proftpd/proftpd.conf",
        )
    )

    # ---------------------------------------------------------
    # 13. U-60: SSH 원격 접속 사용 및 Telnet 차단
    # ---------------------------------------------------------
    rc_s, ssh_st, _ = run_cmd(
        "systemctl is-active ssh 2>/dev/null || systemctl is-active sshd 2>/dev/null"
    )
    rc_t, tel_st, _ = run_cmd(
        "systemctl is-active telnet.socket 2>/dev/null || systemctl is-active inetd 2>/dev/null"
    )
    if rc_s == -1 or rc_t == -1:
        u60_st, u60_cur = "점검오류", "systemctl 명령 실행 실패"
    elif ssh_st == "active" and tel_st != "active":
        u60_st, u60_cur = (
            "양호",
            f"SSH 활성(active), Telnet 비활성({tel_st or 'inactive'})",
        )
    elif tel_st == "active":
        u60_st, u60_cur = "취약", "Telnet 서비스 활성화됨"
    else:
        u60_st, u60_cur = (
            "취약",
            f"SSH 비활성({ssh_st or 'inactive'}) 또는 상태 확인 필요",
        )

    results.append(
        make_item(
            "U-60",
            None,
            "CCE-27285-2",
            "서비스 관리",
            "SSH 원격 접속 사용 및 Telnet 차단",
            u60_st,
            2,
            u60_cur,
            "SSH 활성화 및 Telnet 비활성화",
            "systemctl",
        )
    )

    # ---------------------------------------------------------
    # 14. U-43: 로그의 정기적 검토 및 보고 (수동확인 병행)
    # ---------------------------------------------------------
    _, rsys_st, _ = run_cmd("systemctl is-active rsyslog 2>/dev/null")
    auth_exists = os.path.exists("/var/log/auth.log")
    if rsys_st == "active" and auth_exists:
        u43_st = "수동확인필요"
        u43_cur = (
            "rsyslog 가동 및 /var/log/auth.log 생성 확인 (정기 검토·보고 이력 수동확인 필요)"
        )
    else:
        u43_st = "취약"
        u43_cur = f"로그 수집 환경 미흡 (rsyslog={rsys_st or 'inactive'}, auth.log존재={auth_exists})"

    results.append(
        make_item(
            "U-43",
            None,
            "CCE-27193-2",
            "로그 관리",
            "로그의 정기적 검토 및 보고",
            u43_st,
            3,
            u43_cur,
            "주요 로그 기록 활성화 및 정기적 로그 검토·보고 수행",
            "/var/log/auth.log, systemctl status rsyslog",
        )
    )

    # ---------------------------------------------------------
    # 15. U-72: 정책에 따른 시스템 로깅 설정 (주석 제외 유효 정책만 확인)
    # ---------------------------------------------------------
    rsys_files = ["/etc/rsyslog.conf", "/etc/rsyslog.d/50-default.conf"]
    existing_rsys = [rf for rf in rsys_files if os.path.exists(rf)]

    if not existing_rsys:
        u72_st, u72_cur = "해당없음", "rsyslog 설정 파일 미존재"
    else:
        log_policy_ok = False
        perm_err = False
        read_err = None
        for rf in existing_rsys:
            try:
                active_lines = read_active_lines(rf)
                for line in active_lines:
                    if re.search(r"\b(auth,authpriv|authpriv\.\*)\b", line):
                        log_policy_ok = True
                        break
                if log_policy_ok:
                    break
            except PermissionError:
                perm_err = True
            except Exception as e:
                read_err = str(e)

        if log_policy_ok:
            u72_st, u72_cur = (
                "양호",
                "주석 제외 유효 설정 내 auth/authpriv 필수 로깅 정책 적용됨",
            )
        elif perm_err:
            u72_st, u72_cur = "점검오류", "rsyslog 설정 파일 접근 권한 부족"
        elif read_err:
            u72_st, u72_cur = "점검오류", f"rsyslog 설정 조회 실패: {read_err}"
        else:
            u72_st, u72_cur = "취약", "유효 설정 내 필수 로깅 정책(auth,authpriv) 미적용"

    results.append(
        make_item(
            "U-72",
            None,
            "CCE-27193-2",
            "로그 관리",
            "정책에 따른 시스템 로깅 설정",
            u72_st,
            1,
            u72_cur,
            "auth,authpriv 등 필수 로그 정책 정의",
            "/etc/rsyslog.conf, /etc/rsyslog.d/50-default.conf",
        )
    )

    summary = {
        "total_items": len(results),
        "양호": sum(1 for r in results if r["status"] == "양호"),
        "취약": sum(1 for r in results if r["status"] == "취약"),
        "수동확인필요": sum(1 for r in results if r["status"] == "수동확인필요"),
        "해당없음": sum(1 for r in results if r["status"] == "해당없음"),
        "점검오류": sum(1 for r in results if r["status"] == "점검오류"),
    }

    return {
        "scan_metadata": {
            "target_host": (
                os.uname().nodename if hasattr(os, "uname") else "cce-lab-01"
            ),
            "os": "Ubuntu 24.04.5 LTS",
            "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "scanner_author": "B",
            "scanner_version": "2.2",
        },
        "summary": summary,
        "details": results,
    }


class CCEScanner:
    """Flask API(flask_app.py) 연동을 위한 스캐너 래퍼 클래스"""

    def run_all(self):
        return scan_all()


if __name__ == "__main__":
    scanner = CCEScanner()
    report = scanner.run_all()
    with open("scan_result.json", "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    s = report["summary"]
    print("=== [CCE 15개 항목 진단 완료 (v2.2)] ===")
    print(
        f"요약: 전체 {s['total_items']}개 | 양호: {s['양호']} | 취약: {s['취약']} | "
        f"수동확인필요: {s['수동확인필요']} | 해당없음: {s['해당없음']} | 점검오류: {s['점검오류']}"
    )
    print("상세 결과가 'scan_result.json' 파일로 저장되었습니다.")
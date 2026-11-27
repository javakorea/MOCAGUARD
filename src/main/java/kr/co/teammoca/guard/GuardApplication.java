package kr.co.teammoca.guard;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import org.springframework.scheduling.annotation.EnableScheduling;

/**
 * MOCA Guard — 은행·공공 내부 업무 시스템 앞에 세우는 보안 게이트웨이.
 *
 * <p>보호할 시스템(upstream)의 코드를 고치지 않고 그 앞에서 모든 요청을 받아 넘긴다.
 * 넘기기 전·후에 다섯 가지를 검사한다:
 * <ol>
 *   <li>IP 허용 목록 — 내부 시스템을 인터넷에 열어 두지 않는다</li>
 *   <li>자동화 접근 차단 — 사람이 낼 수 없는 속도의 요청</li>
 *   <li>로그인 방어 — 비밀번호 대입·계정 대입(크리덴셜 스터핑) 탐지와 잠금</li>
 *   <li>2단계 인증(OTP) — 비밀번호가 맞아도 OTP 없이는 못 들어간다</li>
 *   <li>조회량 감시 — 고객 정보 화면을 평소보다 많이 여는 세션 경고·차단</li>
 * </ol>
 * 모든 판단은 접속 기록(SQLite)에 남고 관리 화면(/_guard/)에서 본다.
 */
@SpringBootApplication
@ConfigurationPropertiesScan
@EnableScheduling
public class GuardApplication {

    public static void main(String[] args) {
        // java -jar moca-guard.jar scan 점검설정.json — 게이트웨이를 띄우지 않고 점검 도구만 돌린다
        if (args.length > 0 && args[0].equals("scan")) {
            System.exit(kr.co.teammoca.guard.scan.ScanCli.run(args));
        }
        SpringApplication.run(GuardApplication.class, args);
    }
}

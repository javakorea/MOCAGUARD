package kr.co.teammoca.guard.scan;

import java.io.File;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * 점검 도구 실행 — java -jar moca-guard.jar scan 점검설정.json [보고서폴더]
 * 게이트웨이(웹 서버)를 띄우지 않고 점검만 하고 끝난다. 종료 코드: 0 = 위험 없음, 1 = 위험 있음, 2 = 실행 오류.
 */
public final class ScanCli {

    private static final Logger logger = LoggerFactory.getLogger(ScanCli.class);

    private ScanCli() { }

    public static int run(String[] args) {
        if (args.length < 2) {
            logger.error("사용법: java -jar moca-guard.jar scan 점검설정.json [보고서폴더]");
            return 2;
        }
        try {
            ScanConfig cfg = new ObjectMapper().readValue(new File(args[1]), ScanConfig.class);
            if (cfg.target() == null || !cfg.target().matches("^https?://.+")) {
                logger.error("target 이 http(s) 주소가 아닙니다: {}", cfg.target());
                return 2;
            }
            if (cfg.authorizedBy() == null || cfg.authorizedBy().isBlank()) {
                logger.error("authorizedBy 가 비었습니다 — 점검 대상 기관의 승인(누가·언제)을 적어야 점검합니다. 승인 없는 점검은 불법입니다.");
                return 2;
            }
            logger.info("점검 대상 {} · 승인 {} · 항목 {}", cfg.target(), cfg.authorizedBy(), cfg.checks());
            LocalDateTime at = LocalDateTime.now();
            List<Finding> findings = new Scanner(cfg).run();
            Path out = Path.of(args.length > 2 ? args[2] : "scan-reports");
            Path[] files = ScanReport.write(cfg, findings, out, at);
            Map<String, Long> c = ScanReport.counts(findings);
            for (Finding f : findings) logger.info("[{}] {} — {}", f.result(), f.title(), f.summary());
            logger.info("결과: 위험 {} · 주의 {} · 안전 {} · 확인 불가 {}", c.get("RISK"), c.get("WARN"), c.get("SAFE"), c.get("UNKNOWN"));
            logger.info("보고서: {}", files[0].toAbsolutePath());
            if (files[2] != null) logger.info("PDF: {}", files[2].toAbsolutePath());
            else logger.warn("PDF 를 만들지 않았습니다 — 한글 TrueType 글꼴(.ttf)이 없습니다. GUARD_PDF_FONT=글꼴 경로 로 지정하세요(예: NanumGothic.ttf).");
            return c.get("RISK") > 0 ? 1 : 0;
        } catch (Exception e) {
            logger.error("점검 실패", e);
            return 2;
        }
    }
}

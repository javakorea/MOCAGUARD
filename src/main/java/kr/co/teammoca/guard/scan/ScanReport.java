package kr.co.teammoca.guard.scan;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;

/** 점검 보고서 — 고객에게 그대로 건넬 HTML 한 장 · 같은 내용의 PDF(한글 글꼴이 있을 때) · 기계용 JSON */
final class ScanReport {

    private static final Map<String, String> LABEL = Map.of("SAFE", "안전", "RISK", "위험", "WARN", "주의", "UNKNOWN", "확인 불가");
    private static final Map<String, String> COLOR = Map.of("SAFE", "#1f9d6b", "RISK", "#d64545", "WARN", "#d9921f", "UNKNOWN", "#7a8796");

    private ScanReport() { }

    static Path[] write(ScanConfig cfg, List<Finding> findings, Path outDir, LocalDateTime at) throws Exception {
        Files.createDirectories(outDir);
        String host = cfg.target().replaceAll("^https?://", "").replaceAll("[^A-Za-z0-9.-]", "_");
        String stamp = at.format(DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss"));
        Path html = outDir.resolve("moca-guard-scan-" + host + "-" + stamp + ".html");
        Path json = outDir.resolve("moca-guard-scan-" + host + "-" + stamp + ".json");

        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("target", cfg.target());
        doc.put("authorizedBy", cfg.authorizedBy());
        doc.put("scanFrom", cfg.scanFrom());
        doc.put("at", at.toString());
        doc.put("findings", findings);
        new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT).writeValue(json.toFile(), doc);
        Files.writeString(html, html(cfg, findings, at), StandardCharsets.UTF_8);
        Path pdf = ScanPdf.write(cfg, findings, outDir.resolve("moca-guard-scan-" + host + "-" + stamp + ".pdf"), at);
        return new Path[] { html, json, pdf }; // pdf 는 한글 글꼴이 없으면 null
    }

    static Map<String, Long> counts(List<Finding> findings) {
        Map<String, Long> c = new LinkedHashMap<>();
        for (String k : List.of("RISK", "WARN", "SAFE", "UNKNOWN")) c.put(k, findings.stream().filter(f -> f.result().equals(k)).count());
        return c;
    }

    private static String html(ScanConfig cfg, List<Finding> findings, LocalDateTime at) {
        Map<String, Long> c = counts(findings);
        StringBuilder sb = new StringBuilder();
        sb.append("<!doctype html><html lang=\"ko\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
          .append("<title>MOCA Guard 보안 점검 보고서</title><style>")
          .append("body{font-family:'Malgun Gothic',system-ui,sans-serif;color:#1d2733;max-width:900px;margin:32px auto;padding:0 16px;line-height:1.55}")
          .append("h1{font-size:22px;margin:0 0 4px}.meta{color:#667;font-size:13px}.sum{display:flex;gap:10px;margin:18px 0}")
          .append(".sum div{flex:1;border:1px solid #e1e6ec;border-radius:8px;padding:10px 12px}.sum b{display:block;font-size:24px}")
          .append(".f{border:1px solid #e1e6ec;border-left-width:6px;border-radius:8px;padding:12px 14px;margin:12px 0}")
          .append(".f h3{margin:0;font-size:16px}.tag{display:inline-block;color:#fff;border-radius:10px;padding:1px 9px;font-size:12px;margin-right:6px}")
          .append(".inc{color:#667;font-size:12px}ul{margin:6px 0 6px 18px;padding:0;font-size:13px;color:#445}.adv{background:#f5f7fa;border-radius:6px;padding:8px 10px;font-size:13px}")
          .append(".note{font-size:12px;color:#889;margin-top:24px}</style></head><body>");
        sb.append("<h1>MOCA Guard 보안 점검 보고서</h1>");
        sb.append("<div class=\"meta\">대상 ").append(esc(cfg.target())).append(" · 점검 위치 ").append("external".equalsIgnoreCase(cfg.scanFrom()) ? "사외(인터넷)" : "사내망")
          .append(" · ").append(at.format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm"))).append("<br>승인: ").append(esc(cfg.authorizedBy())).append("</div>");
        sb.append("<div class=\"sum\">");
        for (Map.Entry<String, Long> e : c.entrySet())
            sb.append("<div><span style=\"color:").append(COLOR.get(e.getKey())).append("\">").append(LABEL.get(e.getKey())).append("</span><b>").append(e.getValue()).append("</b></div>");
        sb.append("</div>");
        for (Finding f : findings) {
            String col = COLOR.getOrDefault(f.result(), "#7a8796");
            sb.append("<div class=\"f\" style=\"border-left-color:").append(col).append("\"><h3><span class=\"tag\" style=\"background:").append(col).append("\">")
              .append(LABEL.getOrDefault(f.result(), f.result())).append("</span>").append(esc(f.title())).append("</h3>");
            if (f.incident() != null && !f.incident().isBlank()) sb.append("<div class=\"inc\">관련 사고 유형: ").append(esc(f.incident())).append("</div>");
            sb.append("<p>").append(esc(f.summary())).append("</p>");
            if (f.evidence() != null && !f.evidence().isEmpty()) {
                sb.append("<ul>");
                for (String e : f.evidence()) sb.append("<li>").append(esc(e)).append("</li>");
                sb.append("</ul>");
            }
            sb.append("<div class=\"adv\">권고 — ").append(esc(f.advice())).append("</div></div>");
        }
        sb.append("<div class=\"note\">이 점검은 승인받은 범위에서 시험 계정과 지어낸 계정 이름만 사용했고, 시도 횟수는 상한(대입 ")
          .append(cfg.limits().bruteForceAttempts()).append("회 · 계정 대입 ").append(cfg.limits().stuffingAccounts()).append("개 · 고속 접근 ")
          .append(cfg.limits().burstRequests()).append("회) 안에서만 보냈습니다. 점검 뒤 시험 계정이 잠겼을 수 있습니다.<br>MOCA Guard Scanner 0.1</div></body></html>");
        return sb.toString();
    }

    private static String esc(String s) {
        return s == null ? "" : s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }
}

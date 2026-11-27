package kr.co.teammoca.guard.scan;

import java.awt.Color;
import java.io.IOException;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.apache.pdfbox.pdmodel.font.PDType0Font;

import kr.co.teammoca.guard.pdf.PdfCanvas;

/**
 * 점검 보고서 PDF — HTML 보고서와 같은 내용을 A4 로 그린다(고객 메일·결재 첨부용).
 * 한글 글꼴이 없으면 만들지 않는다(null) — 글꼴 규칙은 PdfCanvas.
 */
final class ScanPdf extends PdfCanvas {

    private static final Map<String, String> LABEL = Map.of("SAFE", "안전", "RISK", "위험", "WARN", "주의", "UNKNOWN", "확인 불가");
    private static final Map<String, Color> COLOR = Map.of("SAFE", GREEN, "RISK", RED, "WARN", AMBER, "UNKNOWN", GRAY);

    private ScanPdf() throws IOException {
        super();
    }

    /** PDF 를 쓰고 경로를 돌려준다. 한글 글꼴이 없으면 쓰지 않고 null */
    static Path write(ScanConfig cfg, List<Finding> findings, Path file, LocalDateTime at) throws IOException {
        if (!available()) return null;
        try (ScanPdf p = new ScanPdf()) {
            p.draw(cfg, findings, at);
            p.finish(file, "MOCA Guard 보안 점검 보고서 — " + cfg.target(), "MOCA Guard 보안 점검 보고서 · " + cfg.target());
        }
        return file;
    }

    private void draw(ScanConfig cfg, List<Finding> findings, LocalDateTime at) throws IOException {
        newPage();
        text(bold, 20, INK, M, y - 20, "MOCA Guard 보안 점검 보고서");
        y -= 34;
        String where = "external".equalsIgnoreCase(cfg.scanFrom()) ? "사외(인터넷)" : "사내망";
        para(reg, 10, MUTED, M, W - 2 * M, "대상 " + cfg.target() + " · 점검 위치 " + where + " · "
                + at.format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm")));
        para(reg, 10, MUTED, M, W - 2 * M, "승인: " + cfg.authorizedBy());
        y -= 10;

        List<Object[]> cards = new ArrayList<>();
        for (Map.Entry<String, Long> e : ScanReport.counts(findings).entrySet())
            cards.add(new Object[] { LABEL.get(e.getKey()), e.getValue(), COLOR.get(e.getKey()) });
        cards(cards, 4);
        y -= 6;

        // 한눈에 보기
        heading("한눈에 보기");
        float labelW = 70;
        for (Finding f : findings) {
            List<String> lines = wrap(reg, 10, f.title(), W - 2 * M - labelW - 16);
            float rowH = lines.size() * 14 + 8;
            need(rowH);
            pill(M, y - 16, LABEL.getOrDefault(f.result(), f.result()), COLOR.getOrDefault(f.result(), MUTED));
            float ly = y - 14;
            for (String l : lines) { text(reg, 10, INK, M + labelW + 8, ly, l); ly -= 14; }
            y -= rowH;
            line(M, y, W - M, y, LINE);
        }
        y -= 18;

        heading("항목별 결과와 권고");
        y -= 2;
        for (Finding f : findings) detail(f);

        y -= 6;
        para(reg, 8.5f, MUTED, M, W - 2 * M, "이 점검은 승인받은 범위에서 시험 계정과 지어낸 계정 이름만 사용했고, 시도 횟수는 상한(대입 "
                + cfg.limits().bruteForceAttempts() + "회 · 계정 대입 " + cfg.limits().stuffingAccounts() + "개 · 고속 접근 "
                + cfg.limits().burstRequests() + "회) 안에서만 보냈습니다. 점검 뒤 시험 계정이 잠겼을 수 있습니다.");
        para(reg, 8.5f, MUTED, M, W - 2 * M, "MOCA Guard Scanner 0.1");
    }

    /** 항목 하나 — 왼쪽 색 띠 + 결과 표 + 제목, 관련 사고, 요약, 근거, 권고 */
    private void detail(Finding f) throws IOException {
        Color col = COLOR.getOrDefault(f.result(), MUTED);
        float inner = W - 2 * M - 18, ix = M + 14;
        List<String> title = wrap(bold, 12, f.title(), inner - 70);
        need(title.size() * 17 + 40); // 제목과 첫 줄은 떨어뜨리지 않는다
        float top = y;
        y -= 6;
        float pw = pill(ix, y - 15, LABEL.getOrDefault(f.result(), f.result()), col);
        float ty = y - 13;
        for (String l : title) { text(bold, 12, INK, ix + pw + 8, ty, l); ty -= 17; }
        y -= title.size() * 17 + 4;
        if (f.incident() != null && !f.incident().isBlank()) top = barPara(top, col, reg, 9, MUTED, ix, inner, "관련 사고 유형: " + f.incident());
        top = barPara(top, col, reg, 10, INK, ix, inner, f.summary());
        if (f.evidence() != null) for (String e : f.evidence()) top = barPara(top, col, reg, 9, MUTED, ix + 10, inner - 10, "· " + e);
        y -= 2;
        for (String l : wrap(reg, 9.5f, "권고 — " + (f.advice() == null ? "" : f.advice()), inner - 16)) {
            if (y - 14 < BOTTOM) { bar(top, col); newPage(); top = y; }
            rect(ix, y - 14, inner, 14, PANEL, null);
            text(reg, 9.5f, INK, ix + 8, y - 10.5f, l);
            y -= 14;
        }
        y -= 6;
        bar(top, col);
        y -= 12;
    }

    /** 왼쪽 색 띠를 이어 가며 문단을 쓴다 — 쪽이 넘어가면 앞 쪽 띠를 마감하고 새 쪽 꼭대기를 돌려준다 */
    private float barPara(float top, Color col, PDType0Font font, float size, Color color, float x, float width, String s) throws IOException {
        float lh = size * 1.5f;
        for (String l : wrap(font, size, s, width)) {
            if (y - lh < BOTTOM) { bar(top, col); newPage(); top = y; }
            text(font, size, color, x, y - size, l);
            y -= lh;
        }
        return top;
    }

    private void bar(float top, Color col) throws IOException {
        rect(M, y, 4, top - y, col, null);
    }
}

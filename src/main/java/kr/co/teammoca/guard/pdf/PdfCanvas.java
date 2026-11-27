package kr.co.teammoca.guard.pdf;

import java.awt.Color;
import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDDocumentInformation;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.font.PDType0Font;

/**
 * A4 한글 PDF 를 위에서 아래로 써 내려가는 바탕 — 점검 보고서(ScanPdf)·월간 점검(AuditPdf)이 함께 쓴다.
 *
 * 한글 글꼴은 저장소에 싣지 않고 그 PC 의 글꼴을 문서에 심는다(쓴 글자만 — subset).
 * 찾는 순서: 환경변수 GUARD_PDF_FONT(·GUARD_PDF_FONT_BOLD) → 맑은 고딕 → 나눔고딕. 하나도 없으면 open() 이 null.
 * TrueType(.ttf) 만 된다 — CFF 방식 OpenType(.otf·Noto CJK .ttc)은 PDFBox 가 심지 못한다.
 */
public class PdfCanvas implements AutoCloseable {

    private static final String[] REGULAR = {
            "C:/Windows/Fonts/malgun.ttf",
            "/usr/share/fonts/truetype/nanum/NanumGothic.ttf",
            "/usr/share/fonts/nanum/NanumGothic.ttf",
            "/Library/Fonts/NanumGothic.ttf",
            System.getProperty("user.home") + "/Library/Fonts/NanumGothic.ttf" };
    private static final String[] BOLD = {
            "C:/Windows/Fonts/malgunbd.ttf",
            "/usr/share/fonts/truetype/nanum/NanumGothicBold.ttf",
            "/usr/share/fonts/nanum/NanumGothicBold.ttf",
            "/Library/Fonts/NanumGothicBold.ttf",
            System.getProperty("user.home") + "/Library/Fonts/NanumGothicBold.ttf" };

    public static final Color INK = new Color(0x1d2733), MUTED = new Color(0x667788), LINE = new Color(0xe1e6ec), PANEL = new Color(0xf5f7fa);
    public static final Color RED = new Color(0xd64545), AMBER = new Color(0xd9921f), GREEN = new Color(0x1f9d6b), GRAY = new Color(0x7a8796);

    protected static final float W = PDRectangle.A4.getWidth(), H = PDRectangle.A4.getHeight();
    protected static final float M = 48, TOP = H - 54, BOTTOM = 56;

    protected final PDDocument doc;
    protected final PDType0Font reg, bold;
    private final Map<PDType0Font, Map<Integer, Boolean>> glyphOk = new HashMap<>();
    protected PDPageContentStream cs;
    protected float y;

    protected PdfCanvas() throws IOException {
        File r = fontFile(false);
        if (r == null) throw new IOException("한글 TrueType 글꼴(.ttf)이 없습니다 — GUARD_PDF_FONT=글꼴 경로 로 지정하세요");
        File b = fontFile(true);
        doc = new PDDocument();
        reg = PDType0Font.load(doc, r);
        bold = b == null || b.equals(r) ? reg : PDType0Font.load(doc, b);
    }

    /** 쓸 수 있는 한글 글꼴 파일 — 없으면 null */
    public static File fontFile(boolean wantBold) {
        String env = System.getenv(wantBold ? "GUARD_PDF_FONT_BOLD" : "GUARD_PDF_FONT");
        if (env != null && !env.isBlank() && new File(env.trim()).isFile()) return new File(env.trim());
        if (wantBold) {
            String reg = System.getenv("GUARD_PDF_FONT"); // 굵은 글꼴을 따로 안 줬으면 보통 글꼴로
            if (reg != null && !reg.isBlank() && new File(reg.trim()).isFile()) return new File(reg.trim());
        }
        for (String p : wantBold ? BOLD : REGULAR) if (new File(p).isFile()) return new File(p);
        return wantBold ? fontFile(false) : null;
    }

    public static boolean available() {
        return fontFile(false) != null;
    }

    /** 바닥글(왼쪽 글 · 「n / 전체」)을 붙이고 저장 */
    protected void finish(Path file, String title, String footer) throws IOException {
        if (cs != null) { cs.close(); cs = null; }
        int n = doc.getNumberOfPages();
        for (int i = 0; i < n; i++) {
            try (PDPageContentStream f = new PDPageContentStream(doc, doc.getPage(i), PDPageContentStream.AppendMode.APPEND, true, true)) {
                f.setStrokingColor(LINE);
                f.moveTo(M, 38); f.lineTo(W - M, 38); f.stroke();
                String right = (i + 1) + " / " + n;
                f.beginText(); f.setFont(reg, 8); f.setNonStrokingColor(MUTED); f.newLineAtOffset(M, 26); f.showText(clean(reg, footer)); f.endText();
                f.beginText(); f.setFont(reg, 8); f.newLineAtOffset(W - M - width(reg, 8, right), 26); f.showText(right); f.endText();
            }
        }
        PDDocumentInformation info = doc.getDocumentInformation();
        info.setTitle(title);
        info.setCreator("MOCA Guard");
        doc.save(file.toFile());
    }

    @Override
    public void close() throws IOException {
        if (cs != null) cs.close();
        doc.close();
    }

    // ── 쪽 ───────────────────────────────────────────────────────

    protected void newPage() throws IOException {
        if (cs != null) cs.close();
        PDPage p = new PDPage(PDRectangle.A4);
        doc.addPage(p);
        cs = new PDPageContentStream(doc, p);
        y = TOP;
    }

    protected void need(float h) throws IOException {
        if (y - h < BOTTOM) newPage();
    }

    // ── 그리기 ───────────────────────────────────────────────────

    protected void text(PDType0Font font, float size, Color color, float x, float baseY, String s) throws IOException {
        cs.beginText();
        cs.setFont(font, size);
        cs.setNonStrokingColor(color);
        cs.newLineAtOffset(x, baseY);
        cs.showText(clean(font, s));
        cs.endText();
    }

    protected void rect(float x, float yy, float w, float h, Color fill, Color stroke) throws IOException {
        if (fill != null) { cs.setNonStrokingColor(fill); cs.addRect(x, yy, w, h); cs.fill(); }
        if (stroke != null) { cs.setStrokingColor(stroke); cs.setLineWidth(0.8f); cs.addRect(x, yy, w, h); cs.stroke(); }
    }

    protected void line(float x1, float y1, float x2, float y2, Color color) throws IOException {
        cs.setStrokingColor(color);
        cs.setLineWidth(0.6f);
        cs.moveTo(x1, y1);
        cs.lineTo(x2, y2);
        cs.stroke();
    }

    /** 문단 — 줄바꿈하며 써 내려가고 쪽이 차면 넘긴다 */
    protected void para(PDType0Font font, float size, Color color, float x, float width, String s) throws IOException {
        float lh = size * 1.5f;
        for (String l : wrap(font, size, s, width)) {
            need(lh);
            text(font, size, color, x, y - size, l);
            y -= lh;
        }
    }

    protected void heading(String s) throws IOException {
        need(40);
        text(bold, 12, INK, M, y - 12, s);
        y -= 22;
    }

    /** 결과 표(색 바탕 글자) — 그린 너비를 돌려준다 */
    protected float pill(float x, float baseY, String label, Color col) throws IOException {
        float w = width(bold, 9, label) + 14;
        rect(x, baseY - 3, w, 15, col, null);
        text(bold, 9, Color.WHITE, x + 7, baseY + 1, label);
        return w;
    }

    /** 숫자 칸 한 줄 — {이름, 값, 색} 여럿을 같은 너비로 */
    protected void cards(List<Object[]> items, int perRow) throws IOException {
        float gap = 10, bw = (W - 2 * M - gap * (perRow - 1)) / perRow, bh = 50;
        for (int i = 0; i < items.size(); i += perRow) {
            need(bh + 10);
            float x = M;
            for (int j = i; j < Math.min(i + perRow, items.size()); j++) {
                Object[] it = items.get(j);
                Color col = (Color) it[2];
                rect(x, y - bh, bw, bh, null, LINE);
                rect(x, y - bh, 4, bh, col, null);
                text(reg, 9.5f, col, x + 12, y - 17, String.valueOf(it[0]));
                text(bold, 20, INK, x + 12, y - 41, String.valueOf(it[1]));
                x += bw + gap;
            }
            y -= bh + gap;
        }
        y -= 8;
    }

    /**
     * 표 — widths 는 비율. 칸 글은 줄바꿈하고, 쪽을 넘기면 머리줄을 다시 그린다. 행이 없으면 empty 한 줄.
     * minRowH 를 주면 행 높이를 그 이상으로(손으로 적을 칸).
     */
    protected void table(String[] heads, float[] widths, List<String[]> rows, String empty, float minRowH) throws IOException {
        float total = 0;
        for (float w : widths) total += w;
        float[] cw = new float[widths.length];
        for (int i = 0; i < widths.length; i++) cw[i] = (W - 2 * M) * widths[i] / total;
        float size = 8.5f, lh = 11.5f, pad = 4;
        need(lh * 3 + pad * 4);
        tableHead(heads, cw, size, pad);
        if (rows.isEmpty()) {
            need(lh + pad * 2);
            text(reg, size, MUTED, M + pad, y - pad - size, empty);
            y -= lh + pad * 2;
            line(M, y, W - M, y, LINE);
            y -= 10;
            return;
        }
        for (String[] row : rows) {
            List<List<String>> cells = new ArrayList<>();
            int lines = 1;
            for (int i = 0; i < cw.length; i++) {
                List<String> c = wrap(reg, size, i < row.length && row[i] != null ? row[i] : "", cw[i] - pad * 2);
                cells.add(c);
                lines = Math.max(lines, c.size());
            }
            float rh = Math.max(lines * lh + pad * 2, minRowH);
            if (y - rh < BOTTOM) { newPage(); tableHead(heads, cw, size, pad); }
            float x = M;
            for (int i = 0; i < cw.length; i++) {
                float ty = y - pad - size;
                for (String l : cells.get(i)) { text(reg, size, INK, x + pad, ty, l); ty -= lh; }
                x += cw[i];
            }
            y -= rh;
            line(M, y, W - M, y, LINE);
        }
        y -= 10;
    }

    private void tableHead(String[] heads, float[] cw, float size, float pad) throws IOException {
        float hh = 11.5f + pad * 2;
        rect(M, y - hh, W - 2 * M, hh, PANEL, null);
        float x = M;
        for (int i = 0; i < cw.length; i++) {
            text(bold, size, MUTED, x + pad, y - pad - size, i < heads.length ? heads[i] : "");
            x += cw[i];
        }
        y -= hh;
    }

    // ── 글자 ─────────────────────────────────────────────────────

    /** 글꼴에 없는 글자(이모지 등)는 ? 로 — 하나 때문에 PDF 전체가 실패하지 않게 */
    protected String clean(PDType0Font font, String s) {
        if (s == null) return "";
        Map<Integer, Boolean> ok = glyphOk.computeIfAbsent(font, k -> new HashMap<>());
        StringBuilder sb = new StringBuilder();
        s.replace('\t', ' ').replace('\r', ' ').replace('\n', ' ').codePoints().forEach(cp -> {
            boolean has = ok.computeIfAbsent(cp, k -> {
                try { font.encode(new String(Character.toChars(k))); return true; } catch (Exception e) { return false; }
            });
            if (has) sb.appendCodePoint(cp); else sb.append('?');
        });
        return sb.toString();
    }

    protected float width(PDType0Font font, float size, String s) throws IOException {
        return font.getStringWidth(clean(font, s)) / 1000f * size;
    }

    /** 낱말 단위로 줄을 나누고, 한 낱말이 줄보다 길면(긴 주소·해시) 글자 단위로 자른다 */
    protected List<String> wrap(PDType0Font font, float size, String s, float maxW) throws IOException {
        List<String> out = new ArrayList<>();
        if (s == null || s.isEmpty()) return out;
        StringBuilder cur = new StringBuilder();
        for (String word : clean(font, s).split(" ")) {
            String trial = cur.length() == 0 ? word : cur + " " + word;
            if (width(font, size, trial) <= maxW) { cur.setLength(0); cur.append(trial); continue; }
            if (cur.length() > 0) { out.add(cur.toString()); cur.setLength(0); }
            if (width(font, size, word) <= maxW) { cur.append(word); continue; }
            for (int i = 0; i < word.length(); ) {
                int cp = word.codePointAt(i);
                String next = cur.toString() + new String(Character.toChars(cp));
                if (width(font, size, next) > maxW && cur.length() > 0) { out.add(cur.toString()); cur.setLength(0); continue; }
                cur.setLength(0); cur.append(next);
                i += Character.charCount(cp);
            }
        }
        if (cur.length() > 0) out.add(cur.toString());
        return out;
    }
}

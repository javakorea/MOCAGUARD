package kr.co.teammoca.guard.store;

import java.io.IOException;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import kr.co.teammoca.guard.pdf.PdfCanvas;

/**
 * 개인정보 접속기록 월간 점검 보고서 PDF — 출력해 소명·서명을 받아 보관하는 결재용 문서.
 * 내용은 AuditLog.report() 그대로(요약 · 위·변조 검사와 마지막 해시 · 소명 대상 표 · 사람별 현황) + 손으로 적는 소명·조치 칸 · 점검 의견 · 서명란.
 */
public final class AuditPdf extends PdfCanvas {

    private AuditPdf() throws IOException {
        super();
    }

    /** 한글 글꼴이 없으면 쓰지 않고 null */
    public static Path write(Map<String, Object> r, String upstream, Path file, LocalDateTime at) throws IOException {
        if (!available()) return null;
        try (AuditPdf p = new AuditPdf()) {
            p.draw(r, upstream, at);
            p.finish(file, "개인정보 접속기록 월간 점검 보고서 " + r.get("month"), "MOCA Guard 개인정보 접속기록 월간 점검 · " + r.get("month"));
        }
        return file;
    }

    @SuppressWarnings("unchecked")
    private void draw(Map<String, Object> r, String upstream, LocalDateTime at) throws IOException {
        List<Map<String, Object>> mass = (List<Map<String, Object>>) r.get("mass");
        List<Map<String, Object>> off = (List<Map<String, Object>>) r.get("offHours");
        List<Map<String, Object>> dl = (List<Map<String, Object>>) r.get("downloads");
        List<Map<String, Object>> users = (List<Map<String, Object>>) r.get("perUser");
        Map<String, Object> ig = (Map<String, Object>) r.get("integrity");
        long noUser = ((Number) r.get("noUser")).longValue();

        newPage();
        text(bold, 19, INK, M, y - 20, "개인정보 접속기록 월간 점검 보고서");
        y -= 34;
        para(reg, 10, MUTED, M, W - 2 * M, "점검 대상 월 " + r.get("month") + " · 보호 대상 시스템 " + upstream
                + " · 작성 " + at.format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm")));
        para(reg, 9, MUTED, M, W - 2 * M, "근거: 개인정보의 안전성 확보조치 기준 제8조(접속기록의 보관 및 점검) — 접속기록을 월 1회 이상 점검하고,"
                + " 개인정보를 다운로드한 것이 발견되면 그 사유를 확인한다.");
        y -= 8;

        List<Object[]> cards = new ArrayList<>();
        cards.add(new Object[] { "처리 건수", r.get("total"), GREEN });
        cards.add(new Object[] { "정보주체 수", r.get("subjects"), GREEN });
        cards.add(new Object[] { "대량 처리(하루 " + r.get("massDistinct") + "명↑)", mass.size(), mass.isEmpty() ? GREEN : RED });
        cards.add(new Object[] { "업무 시간 외(" + r.get("workHours") + "·주말)", off.size(), off.isEmpty() ? GREEN : AMBER });
        cards.add(new Object[] { "다운로드", dl.size(), dl.isEmpty() ? GREEN : AMBER });
        cards.add(new Object[] { "로그인 확인 안 됨", noUser, noUser == 0 ? GREEN : AMBER });
        cards(cards, 3);

        heading("1. 기록 무결성(위·변조 검사)");
        boolean ok = Boolean.TRUE.equals(ig.get("ok"));
        para(bold, 10, ok ? GREEN : RED, M, W - 2 * M, String.valueOf(ig.get("msg")));
        if (ig.get("lastHash") != null) {
            para(reg, 9, MUTED, M, W - 2 * M, "마지막 해시 — 이 출력본에 남겨 두고 다음 달 보고서의 기록과 대조합니다(기록을 통째로 다시 쓴 경우를 찾는 근거).");
            para(reg, 9, INK, M + 8, W - 2 * M - 8, String.valueOf(ig.get("lastHash")));
        }
        y -= 10;

        heading("2. 소명 대상 — 대량 처리(하루 서로 다른 고객 " + r.get("massDistinct") + "명 이상)");
        table(new String[] { "계정", "날짜", "고객 수", "건수", "소명·조치" }, new float[] { 2, 2, 1.2f, 1.2f, 5 },
                rows(mass, "USERNAME", "DAY", "SUBJECTS", "CNT", null), "해당 없음", 26);

        heading("3. 소명 대상 — 업무 시간 외(" + r.get("workHours") + " 밖·주말)");
        table(new String[] { "계정", "날짜", "건수", "처음", "마지막", "소명·조치" }, new float[] { 2, 2, 1, 1, 1, 5 },
                rows(off, "USERNAME", "DAY", "CNT", "FIRST_T", "LAST_T", null), "해당 없음", 26);

        heading("4. 다운로드 — 사유 확인");
        table(new String[] { "일시", "계정", "IP", "경로", "고객", "바이트", "다운로드 사유" }, new float[] { 2.2f, 1.4f, 1.6f, 2.6f, 1, 1.2f, 3.5f },
                rows(dl, "AT", "USERNAME", "IP", "PATH", "SUBJECT", "BYTES", null), "해당 없음", 26);

        heading("5. 로그인 확인 안 된 처리");
        para(reg, 9.5f, noUser == 0 ? INK : RED, M, W - 2 * M, noUser == 0 ? "없음"
                : noUser + "건 — 게이트웨이가 로그인을 보지 못한 세션으로 고객 정보가 처리됐습니다. 업무 시스템의 인증 누락이나 게이트웨이를 거치지 않은 로그인을 확인하세요.");
        y -= 10;

        heading("6. 사람별 처리 현황");
        table(new String[] { "계정", "건수", "고객 수", "수정·삭제", "다운로드", "업무 시간 외", "처음", "마지막" },
                new float[] { 2, 1, 1, 1.1f, 1.1f, 1.3f, 2.4f, 2.4f },
                rows(users, "USERNAME", "CNT", "SUBJECTS", "CHANGES", "DOWNLOADS", "OFF_HOURS", "FIRST_AT", "LAST_AT"), "기록 없음", 0);

        need(64 + 40); // 제목과 빈칸을 한 쪽에
        heading("7. 점검 의견");
        rect(M, y - 64, W - 2 * M, 64, null, LINE);
        y -= 76;

        signatures();
    }

    /** 서명란 — 점검자 · 개인정보 보호책임자 */
    private void signatures() throws IOException {
        float[] h = { 22, 22, 22, 40 };
        float total = 0;
        for (float v : h) total += v;
        need(total + 30);
        heading("확인");
        String[] rowsLabel = { "구분", "소속·성명", "점검일", "서명" };
        float c0 = 90, cw = (W - 2 * M - c0) / 2;
        float top = y;
        for (int i = 0; i < h.length; i++) {
            if (i == 0) rect(M, y - h[i], W - 2 * M, h[i], PANEL, null);
            text(i == 0 ? bold : reg, 9, i == 0 ? MUTED : INK, M + 8, y - h[i] / 2 - 3, rowsLabel[i]);
            if (i == 0) {
                text(bold, 9, MUTED, M + c0 + 8, y - h[i] / 2 - 3, "점검자");
                text(bold, 9, MUTED, M + c0 + cw + 8, y - h[i] / 2 - 3, "개인정보 보호책임자");
            }
            y -= h[i];
            line(M, y, W - M, y, LINE);
        }
        line(M, top, W - M, top, LINE);
        for (float x : new float[] { M, M + c0, M + c0 + cw, W - M }) line(x, top, x, y, LINE);
        y -= 10;
    }

    private static List<String[]> rows(List<Map<String, Object>> list, String... keys) {
        List<String[]> out = new ArrayList<>();
        for (Map<String, Object> m : list) {
            String[] row = new String[keys.length];
            for (int i = 0; i < keys.length; i++) {
                Object v = keys[i] == null ? null : m.get(keys[i]);
                row[i] = v == null ? "" : String.valueOf(v);
            }
            out.add(row);
        }
        return out;
    }
}

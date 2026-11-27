package kr.co.teammoca.guard.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.YearMonth;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import kr.co.teammoca.guard.config.GuardProperties;

class AuditLogTest {

    GuardStore store;
    AuditLog audit;

    @BeforeEach
    void setUp() throws Exception {
        Path db = Files.createTempFile("guard-audit", ".db");
        GuardProperties props = new GuardProperties(null, db.toString(), null, null, null, null, null, null, null,
                new GuardProperties.Audit(true, List.of("/customer/{id}", "/loan/{id}/history"), List.of("custNo"),
                        List.of("/customer/export/**"), 0, "08-20", 3), null, null);
        store = new GuardStore(props, null);
        audit = new AuditLog(props, store);
    }

    @Test
    void findsSubject() {
        assertEquals("7", audit.subject("/customer/7", null));
        assertEquals("C-9", audit.subject("/loan/C-9/history", null));
        assertNull(audit.subject("/menu", null));
        assertEquals("55", audit.subject("/customer/export/all", Map.of("custNo", new String[] { "55" })));
        assertEquals("", audit.subject("/customer/export/all", Map.of()));
        assertEquals("다운로드", AuditLog.action("GET", true));
        assertEquals("수정", AuditLog.action("POST", false));
    }

    @Test
    void monthlyReportAndTamperCheck() throws Exception {
        LocalDateTime tue = LocalDateTime.of(2026, 11, 3, 10, 0);
        for (int i = 1; i <= 4; i++) audit.record(tue.plusMinutes(i), "kim", "10.1.1.5", "GET", "/customer/" + i, String.valueOf(i), "조회", 200, 70);
        audit.record(LocalDateTime.of(2026, 11, 3, 23, 10), "kim", "10.1.1.5", "GET", "/customer/9", "9", "조회", 200, 70); // 밤
        audit.record(LocalDateTime.of(2026, 11, 7, 11, 0), "lee", "10.1.1.6", "GET", "/customer/2", "2", "조회", 200, 70);  // 토요일
        audit.record(tue.plusHours(2), "kim", "10.1.1.5", "GET", "/customer/export/all", "", "다운로드", 200, 52000);
        audit.record(tue.plusHours(3), null, "10.1.1.7", "GET", "/customer/3", "3", "조회", 200, 70);
        audit.record(LocalDateTime.of(2026, 10, 30, 10, 0), "kim", "10.1.1.5", "GET", "/customer/1", "1", "조회", 200, 70); // 지난달

        Map<String, Object> r = audit.report(YearMonth.of(2026, 11));
        assertEquals(8L, r.get("total"));
        assertEquals(1, ((List<?>) r.get("mass")).size(), "kim 하루 고객 6명 ≥ 3");
        assertEquals(2, ((List<?>) r.get("offHours")).size(), "kim 밤 · lee 토요일");
        assertEquals(1, ((List<?>) r.get("downloads")).size());
        assertEquals(1L, r.get("noUser"));
        assertTrue((Boolean) ((Map<?, ?>) r.get("integrity")).get("ok"));

        assertEquals(2, audit.search(null, "2", null, null, 100).size(), "고객 2번을 본 사람: kim·lee");

        StringWriter w = new StringWriter();
        audit.csv(YearMonth.of(2026, 11), w);
        assertTrue(w.toString().startsWith("﻿번호,접속일시,계정"));
        assertEquals(1 + 8, w.toString().split("\r\n").length);

        if (kr.co.teammoca.guard.pdf.PdfCanvas.available()) {
            Path pdf = Files.createTempFile("audit", ".pdf");
            AuditPdf.write(r, "http://127.0.0.1:19000", pdf, LocalDateTime.of(2026, 12, 1, 9, 0));
            try (var d = org.apache.pdfbox.Loader.loadPDF(pdf.toFile())) {
                String t = new org.apache.pdfbox.text.PDFTextStripper().getText(d);
                assertTrue(t.contains("개인정보 접속기록 월간 점검 보고서"));
                assertTrue(t.contains("소명·조치") && t.contains("다운로드 사유") && t.contains("개인정보 보호책임자"));
                assertTrue(t.contains("/customer/export/all"));
            }
            Files.deleteIfExists(pdf);
        }

        store.jdbc().update("UPDATE GUARD_AUDIT SET SUBJECT = '999' WHERE ID = 3"); // 기록 고치기
        Map<String, Object> v = audit.verify();
        assertFalse((Boolean) v.get("ok"));
        assertEquals(3L, v.get("brokenAt"));
    }

    @Test
    void chainSurvivesPurgeOfOldRows() {
        for (int i = 0; i < 5; i++) audit.record(LocalDateTime.of(2026, 11, 3, 10, i), "kim", "10.1.1.5", "GET", "/customer/" + i, String.valueOf(i), "조회", 200, 1);
        store.jdbc().update("DELETE FROM GUARD_AUDIT WHERE ID <= 2"); // 보관 기간이 지나 앞부분이 지워진 상황
        assertTrue((Boolean) audit.verify().get("ok"));
        assertEquals(3L, audit.verify().get("checked"));
    }
}

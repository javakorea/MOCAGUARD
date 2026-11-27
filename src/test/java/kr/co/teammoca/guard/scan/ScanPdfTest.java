package kr.co.teammoca.guard.scan;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.text.PDFTextStripper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.fasterxml.jackson.databind.ObjectMapper;

class ScanPdfTest {

    @TempDir
    Path dir;

    @Test
    void writesKoreanPdfAcrossPages() throws Exception {
        assumeTrue(kr.co.teammoca.guard.pdf.PdfCanvas.available(), "이 PC 에 한글 TrueType 글꼴이 없어 건너뜀");
        ScanConfig cfg = new ObjectMapper().readValue("{\"target\":\"http://127.0.0.1:19000\",\"authorizedBy\":\"시험 — 홍길동 2026-11-06\"}", ScanConfig.class);
        List<Finding> fs = new ArrayList<>();
        String longEvidence = "http://127.0.0.1:19000/customer/" + "a".repeat(300); // 줄보다 긴 낱말
        for (int i = 0; i < 12; i++)
            fs.add(new Finding("t" + i, "권한 검사 누락(남의 번호로 바꿔 열기) " + i, "BNK부산은행형", i % 2 == 0 ? "RISK" : "SAFE",
                    "시험 계정으로 남의 번호 3건이 열립니다 — 번호만 바꾸면 다른 고객 정보가 보입니다. 🔥", List.of("근거 하나", longEvidence),
                    "업무 시스템에서 조회할 때 로그인한 사람이 그 번호의 주인인지 확인하세요."));
        Path pdf = ScanPdf.write(cfg, fs, dir.resolve("r.pdf"), LocalDateTime.of(2026, 11, 6, 19, 0));
        assertNotNull(pdf);
        assertEquals("%PDF", new String(Files.readAllBytes(pdf), 0, 4));
        try (PDDocument d = Loader.loadPDF(pdf.toFile())) {
            assertTrue(d.getNumberOfPages() >= 2, "항목 12개는 여러 쪽");
            String text = new PDFTextStripper().getText(d);
            assertTrue(text.contains("MOCA Guard 보안 점검 보고서"));
            assertTrue(text.contains("권한 검사 누락"));
            assertTrue(text.contains("1 / " + d.getNumberOfPages()));
        }
    }
}

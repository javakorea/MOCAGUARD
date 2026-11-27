package kr.co.teammoca.guard.web;

import static org.junit.jupiter.api.Assertions.assertNotNull;

import org.junit.jupiter.api.Test;

/** 관제 화면의 MOCA 엔진이 jar 에 실렸는지 — 원본(moca.home)을 못 찾으면 빌드가 조용히 엔진 없이 끝나므로 여기서 멈춘다 */
class MocaEngineBundledTest {

    @Test
    void engineIsOnClasspath() {
        for (String f : new String[] { "moca.js", "grid.js", "form.js", "layout.js", "tab.js" })
            assertNotNull(getClass().getResource("/static/_guard/vendor/moca/js/" + f),
                    "MOCA 엔진 js/" + f + " 가 없습니다 — moca-engine 을 옆에 두거나 mvn -Dmoca.home=<vendor/moca 경로>");
        assertNotNull(getClass().getResource("/static/_guard/vendor/moca/css/moca.css"), "MOCA 엔진 CSS 가 없습니다");
    }
}

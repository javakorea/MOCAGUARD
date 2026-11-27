package kr.co.teammoca.guard.web;

import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import org.springframework.stereotype.Component;

import jakarta.servlet.http.HttpServletRequest;
import kr.co.teammoca.guard.config.GuardProperties;

/** 보호할 시스템(upstream)으로 요청을 그대로 넘기고 응답을 받는다 — 넘겨 보내기(리다이렉트)는 따라가지 않고 브라우저에 그대로 준다 */
@Component
public class Upstream {

    /** 홉마다 다시 정하는 헤더와 자바 HttpClient 가 직접 못 넣게 막은 헤더 — 넘기지 않는다 */
    private static final Set<String> SKIP_REQUEST = Set.of("host", "connection", "content-length", "expect", "upgrade",
            "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "http2-settings");
    static final Set<String> SKIP_RESPONSE = Set.of("connection", "keep-alive", "transfer-encoding", "proxy-connection", "trailer", "upgrade");

    private final String base;
    private final HttpClient http = HttpClient.newBuilder()
            .version(HttpClient.Version.HTTP_1_1)
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(Duration.ofSeconds(10))
            .build();

    public Upstream(GuardProperties props) {
        this.base = props.upstream();
    }

    /** body 가 null 이면 요청 본문을 흘려보내고, 있으면(로그인처럼 이미 읽은 경우) 그 바이트를 보낸다 */
    public HttpResponse<InputStream> send(HttpServletRequest req, String clientIp, byte[] body) throws Exception {
        String q = req.getQueryString();
        URI uri = URI.create(base + req.getRequestURI() + (q == null ? "" : "?" + q));
        HttpRequest.Builder b = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(120));
        for (String name : Collections.list(req.getHeaderNames())) {
            if (SKIP_REQUEST.contains(name.toLowerCase(Locale.ROOT))) continue;
            for (String v : Collections.list(req.getHeaders(name))) b.header(name, v);
        }
        String prior = req.getHeader("X-Forwarded-For");
        b.setHeader("X-Forwarded-For", prior == null || prior.isBlank() ? clientIp : prior + ", " + clientIp);
        b.setHeader("X-Forwarded-Proto", req.getScheme());
        if (req.getHeader("Host") != null) b.setHeader("X-Forwarded-Host", req.getHeader("Host"));

        HttpRequest.BodyPublisher pub;
        if (body != null) {
            pub = HttpRequest.BodyPublishers.ofByteArray(body);
        } else if (hasBody(req)) {
            InputStream in = req.getInputStream();
            pub = HttpRequest.BodyPublishers.ofInputStream(() -> in);
        } else {
            pub = HttpRequest.BodyPublishers.noBody();
        }
        b.method(req.getMethod(), pub);
        return http.send(b.build(), HttpResponse.BodyHandlers.ofInputStream());
    }

    /** upstream 주소로 넘겨 보내라는 응답은 게이트웨이 주소(상대 경로)로 바꾼다 — 브라우저가 게이트웨이를 건너뛰지 않게 */
    public String rewriteLocation(String location) {
        if (location != null && location.startsWith(base)) {
            String rest = location.substring(base.length());
            return rest.isEmpty() ? "/" : rest;
        }
        return location;
    }

    static List<String> setCookies(HttpHeaders h) {
        return h.allValues("set-cookie");
    }

    private static boolean hasBody(HttpServletRequest req) {
        if (req.getContentLengthLong() > 0) return true;
        String te = req.getHeader("Transfer-Encoding");
        return te != null && te.toLowerCase(Locale.ROOT).contains("chunked");
    }
}

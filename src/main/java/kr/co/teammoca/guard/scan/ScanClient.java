package kr.co.teammoca.guard.scan;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.databind.ObjectMapper;

/** 점검용 HTTP — 넘겨 보내기를 따라가지 않고, 쿠키는 jar 에 직접 담는다(로그인한 세션과 안 한 세션을 갈라 쓰려고) */
final class ScanClient {

    static final String UA = "MOCA-Guard-Scanner/0.1 (authorized security assessment)";
    private static final ObjectMapper JSON = new ObjectMapper();

    record Resp(int status, Map<String, List<String>> headers, String body, long ms) {
        String header(String name) {
            for (Map.Entry<String, List<String>> e : headers.entrySet())
                if (e.getKey().equalsIgnoreCase(name) && !e.getValue().isEmpty()) return e.getValue().get(0);
            return null;
        }
        List<String> headers(String name) {
            for (Map.Entry<String, List<String>> e : headers.entrySet()) if (e.getKey().equalsIgnoreCase(name)) return e.getValue();
            return List.of();
        }
        String location() { String l = header("location"); return l == null ? "" : l; }
    }

    private final String base;
    private final HttpClient http = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(Duration.ofSeconds(10))
            .build();

    ScanClient(String base) {
        this.base = base;
    }

    Resp get(String path, Map<String, String> jar) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(uri(path)).timeout(Duration.ofSeconds(20)).header("User-Agent", UA)
                .header("Accept", "text/html,application/json;q=0.9,*/*;q=0.8").GET();
        cookies(b, jar);
        return send(b.build(), jar);
    }

    Resp login(ScanConfig.Login L, String user, String pw, Map<String, String> jar) throws Exception {
        String body, ct;
        if (L.contentType().equalsIgnoreCase("json")) {
            Map<String, String> m = new LinkedHashMap<>();
            m.put(L.usernameParam(), user);
            m.put(L.passwordParam(), pw);
            body = JSON.writeValueAsString(m);
            ct = "application/json";
        } else {
            body = enc(L.usernameParam()) + "=" + enc(user) + "&" + enc(L.passwordParam()) + "=" + enc(pw);
            ct = "application/x-www-form-urlencoded";
        }
        HttpRequest.Builder b = HttpRequest.newBuilder(uri(L.path())).timeout(Duration.ofSeconds(20)).header("User-Agent", UA)
                .header("Content-Type", ct).header("Accept", "text/html,application/json")
                .method(L.method(), HttpRequest.BodyPublishers.ofString(body));
        cookies(b, jar);
        return send(b.build(), jar);
    }

    private Resp send(HttpRequest req, Map<String, String> jar) throws Exception {
        long t = System.nanoTime();
        HttpResponse<String> r = http.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        long ms = (System.nanoTime() - t) / 1_000_000;
        if (jar != null) {
            for (String sc : r.headers().allValues("set-cookie")) {
                String kv = sc.split(";", 2)[0];
                int i = kv.indexOf('=');
                if (i > 0) jar.put(kv.substring(0, i).trim(), kv.substring(i + 1).trim());
            }
        }
        String body = r.body();
        if (body != null && body.length() > 200_000) body = body.substring(0, 200_000);
        return new Resp(r.statusCode(), r.headers().map(), body == null ? "" : body, ms);
    }

    private URI uri(String path) {
        if (path.startsWith("http://") || path.startsWith("https://")) return URI.create(path);
        return URI.create(base + (path.startsWith("/") ? path : "/" + path));
    }

    private static void cookies(HttpRequest.Builder b, Map<String, String> jar) {
        if (jar == null || jar.isEmpty()) return;
        StringBuilder sb = new StringBuilder();
        jar.forEach((k, v) -> sb.append(sb.length() == 0 ? "" : "; ").append(k).append('=').append(v));
        b.header("Cookie", sb.toString());
    }

    private static String enc(String s) {
        return URLEncoder.encode(s == null ? "" : s, StandardCharsets.UTF_8);
    }
}

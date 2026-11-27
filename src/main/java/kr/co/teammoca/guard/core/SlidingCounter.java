package kr.co.teammoca.guard.core;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** 키마다 「최근 N 밀리초 안에 몇 번」을 센다 — 로그인 실패·요청 수·조회 수에 같이 쓴다 */
public final class SlidingCounter {

    private final long windowMs;
    private final Map<String, Deque<Long>> hits = new ConcurrentHashMap<>();

    public SlidingCounter(long windowMs) {
        this.windowMs = windowMs;
    }

    /** 한 번 더하고 창 안의 개수를 돌려준다 */
    public int add(String key, long now) {
        Deque<Long> q = hits.computeIfAbsent(key, k -> new ArrayDeque<>());
        synchronized (q) {
            q.addLast(now);
            trim(q, now);
            return q.size();
        }
    }

    public int count(String key, long now) {
        Deque<Long> q = hits.get(key);
        if (q == null) return 0;
        synchronized (q) {
            trim(q, now);
            return q.size();
        }
    }

    public void reset(String key) {
        hits.remove(key);
    }

    /** 오래된 키를 버린다(메모리) — 스케줄러가 부른다 */
    public void sweep(long now) {
        hits.entrySet().removeIf(e -> {
            Deque<Long> q = e.getValue();
            synchronized (q) {
                trim(q, now);
                return q.isEmpty();
            }
        });
    }

    private void trim(Deque<Long> q, long now) {
        while (!q.isEmpty() && now - q.peekFirst() > windowMs) q.pollFirst();
    }
}

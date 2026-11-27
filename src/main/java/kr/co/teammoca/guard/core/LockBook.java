package kr.co.teammoca.guard.core;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** 잠금 장부 — 「사용자:hong」「ip:1.2.3.4」「session:…」 같은 키를 정해진 시각까지 막는다 */
public final class LockBook {

    public record Lock(String key, long until, String reason) { }

    private final Map<String, Lock> locks = new ConcurrentHashMap<>();

    public void lock(String key, long until, String reason) {
        locks.merge(key, new Lock(key, until, reason), (a, b) -> a.until() >= b.until() ? a : b);
    }

    /** 잠겨 있으면 그 잠금, 아니면 null */
    public Lock active(String key, long now) {
        Lock l = locks.get(key);
        if (l == null) return null;
        if (l.until() <= now) {
            locks.remove(key, l);
            return null;
        }
        return l;
    }

    public boolean unlock(String key) {
        return locks.remove(key) != null;
    }

    public List<Lock> list(long now) {
        List<Lock> out = new ArrayList<>();
        for (Lock l : locks.values()) if (l.until() > now) out.add(l);
        out.sort((a, b) -> Long.compare(b.until(), a.until()));
        return out;
    }

    public void sweep(long now) {
        locks.values().removeIf(l -> l.until() <= now);
    }
}

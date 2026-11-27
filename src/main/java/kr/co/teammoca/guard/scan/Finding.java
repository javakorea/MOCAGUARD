package kr.co.teammoca.guard.scan;

import java.util.List;

/**
 * 점검 결과 하나.
 * result: SAFE(방어 있음) · RISK(구멍) · WARN(약함·권고) · UNKNOWN(판단 못 함 — 까닭을 evidence 에)
 */
public record Finding(String id, String title, String incident, String result, String summary, List<String> evidence, String advice) { }

package cn.simpmc.ipcheck.model;

public record GeoCacheEntry(String ip, String payload, long fetchedAt) {
}

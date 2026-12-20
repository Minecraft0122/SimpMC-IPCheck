package cn.simpmc.ipcheck.model;

public record AuditEntry(long at, String actor, String action, String target, String detail) {
}

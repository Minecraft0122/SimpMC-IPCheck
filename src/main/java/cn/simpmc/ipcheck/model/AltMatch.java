package cn.simpmc.ipcheck.model;

/** Another account that AuthMe last saw on the same address. */
public record AltMatch(String name, String ip) {
}

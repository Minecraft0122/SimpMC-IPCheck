package cn.simpmc.ipcheck.model;

public record GeoInfo(String ip, String country, String region, String city, String isp, String asn,
                      boolean proxy, boolean hosting) {
}

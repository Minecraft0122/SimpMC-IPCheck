package cn.simpmc.ipcheck.model;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

/** A snapshot of the data AuthMe keeps for one account. */
public record AuthProfile(String name, Optional<UUID> uuid, Instant registeredAt,
                          Optional<String> registrationIp, Optional<Instant> lastLoginAt,
                          Optional<String> lastLoginIp) {
}

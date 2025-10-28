package com.example.auth.security;

import com.example.auth.config.AppConfig;
import com.example.auth.util.DeviceUtils;
import com.example.auth.util.NetUtils;
import com.example.auth.util.GeoUtils;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.Map;

public class LoginAttemptTracker {
    private static final Map<String, Integer> failedAttempts = new HashMap<>();
    private static final Map<String, Long> lockTime = new HashMap<>();
    private static final Map<String, LoginAttempt> attempts = new HashMap<>();

    public static class LoginAttempt {
        private final String username;
        private final String ipAddress;
        private final String location;
        private final String userAgent;
        private final String deviceInfo;
        private final LocalDateTime timestamp;
        private final boolean success;
        private final String sessionId;

        public LoginAttempt(String username, String ipAddress, String location, String userAgent, String deviceInfo,
                             boolean success, String sessionId) {
            this.username = username;
            this.ipAddress = ipAddress;
            this.location = location;
            this.userAgent = userAgent;
            this.deviceInfo = deviceInfo;
            this.timestamp = LocalDateTime.now();
            this.success = success;
            this.sessionId = sessionId;
        }

        @Override
        public String toString() {
            return String.format(
                    "Login Attempt\n" +
                    "- User: %s\n" +
                    "- IP: %s\n" +
                    "- Location: %s\n" +
                    "- Success: %s\n" +
                    "- Time: %s\n" +
                    "- Device: %s",
                    username,
                    ipAddress,
                    location,
                    success,
                    timestamp.format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")),
                    deviceInfo);
        }
    }

    public record SecurityInfo(String ipAddress, String location, String userAgent, String deviceInfo) {}

    public static SecurityInfo gatherSecurityInfo(String username) {
        String ip = AppConfig.ENABLE_PUBLIC_IP_LOOKUP ? NetUtils.getPublicIp() : NetUtils.getLocalIp();
        String location = GeoUtils.getLocationForIp(ip);
        String userAgent = "Java/" + System.getProperty("java.version") + " " + System.getProperty("os.name");
        String device = DeviceUtils.fingerprint();
        return new SecurityInfo(ip, location, userAgent, device);
    }

    public static void trackLoginAttempt(String username, boolean success, String sessionId) {
        SecurityInfo info = gatherSecurityInfo(username);
        LoginAttempt at = new LoginAttempt(username, info.ipAddress(), info.location(), info.userAgent(), info.deviceInfo(), success, sessionId);
        attempts.put(username + "_" + System.currentTimeMillis(), at);
        System.out.println("SECURITY LOG:\n" + at);
        if (!success) incrementFailedAttempts(username);
    }

    public static boolean isLocked(String username) {
        if (!failedAttempts.containsKey(username)) return false;
        long lockUntil = lockTime.getOrDefault(username, 0L);
        if (lockUntil > 0 && System.currentTimeMillis() > lockUntil) {
            resetFailedAttempts(username);
            return false;
        }
        int attempts = failedAttempts.getOrDefault(username, 0);
        return attempts >= AppConfig.MAX_FAILED_ATTEMPTS && lockUntil > System.currentTimeMillis();
    }

    public static void incrementFailedAttempts(String username) {
        int attemptsCount = failedAttempts.getOrDefault(username, 0) + 1;
        failedAttempts.put(username, attemptsCount);
        if (attemptsCount >= AppConfig.MAX_FAILED_ATTEMPTS) {
            long lockUntilTime = System.currentTimeMillis() + AppConfig.LOCK_TIME_MS;
            lockTime.put(username, lockUntilTime);
            System.out.println("ALERT: Account locked due to multiple failed attempts.");
        }
    }

    public static int getFailedAttempts(String username) { return failedAttempts.getOrDefault(username, 0); }

    public static void resetFailedAttempts(String username) { failedAttempts.remove(username); lockTime.remove(username); }

    public static void showLoginStatus(String username) {
        if (isLocked(username)) {
            long lockUntil = lockTime.get(username);
            long remaining = (lockUntil - System.currentTimeMillis()) / 1000;
            System.out.println("Account LOCKED. Time remaining: " + remaining + " seconds");
        } else {
            int attemptsRemaining = AppConfig.MAX_FAILED_ATTEMPTS - getFailedAttempts(username);
            System.out.println("Login Status for " + username + ": Attempts remaining: " + attemptsRemaining);
        }
    }
}

package com.example.auth.session;

import com.example.auth.config.AppConfig;

import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class SessionManager {
    public static class Session {
        private final String sessionId;
        private final String username;
        private final String userRole;
        private final String ipAddress;
        private final String userAgent;
        private final String deviceFingerprint;
        private final boolean persistent;
        private LocalDateTime creationTime;
        private LocalDateTime lastAccessTime;
        private LocalDateTime expirationTime;
        private final Map<String, Object> attributes = new HashMap<>();

        public Session(String sessionId, String username, String userRole, String ipAddress,
                       String userAgent, String deviceFingerprint, boolean persistent, int timeoutMinutes) {
            this.sessionId = sessionId;
            this.username = username;
            this.userRole = userRole;
            this.ipAddress = ipAddress;
            this.userAgent = userAgent;
            this.deviceFingerprint = deviceFingerprint;
            this.persistent = persistent;
            this.creationTime = LocalDateTime.now();
            this.lastAccessTime = LocalDateTime.now();
            this.expirationTime = LocalDateTime.now().plusMinutes(timeoutMinutes);
        }

        public String getSessionId() { return sessionId; }
        public String getUsername() { return username; }
        public String getUserRole() { return userRole; }
        public String getIpAddress() { return ipAddress; }
        public String getUserAgent() { return userAgent; }
        public String getDeviceFingerprint() { return deviceFingerprint; }
        public boolean isPersistent() { return persistent; }
        public LocalDateTime getCreationTime() { return creationTime; }
        public LocalDateTime getLastAccessTime() { return lastAccessTime; }
        public LocalDateTime getExpirationTime() { return expirationTime; }

        public void updateLastAccessTime() { this.lastAccessTime = LocalDateTime.now(); }
        public void extendSession(int minutes) { this.expirationTime = LocalDateTime.now().plusMinutes(minutes); }
        public boolean isExpired() { return LocalDateTime.now().isAfter(expirationTime); }
        public long getRemainingTimeMinutes() { return ChronoUnit.MINUTES.between(LocalDateTime.now(), expirationTime); }
        public String getSessionDuration() {
            long minutes = ChronoUnit.MINUTES.between(creationTime, LocalDateTime.now());
            if (minutes < 60) return minutes + " minutes";
            long h = minutes / 60, m = minutes % 60; return h + "h " + m + "m";
        }
        public void setAttribute(String k, Object v) { attributes.put(k, v); }
        public Object getAttribute(String k) { return attributes.get(k); }
        public void removeAttribute(String k) { attributes.remove(k); }
    }

    private static final Map<String, Session> sessions = new ConcurrentHashMap<>();
    private static final Map<String, Integer> userSessionCounts = new ConcurrentHashMap<>();
    private static final SecureRandom secureRandom = new SecureRandom();

    public static String generateSessionId() {
        byte[] randomBytes = new byte[32];
        secureRandom.nextBytes(randomBytes);
        byte[] ts = String.valueOf(System.currentTimeMillis()).getBytes();
        byte[] combined = new byte[randomBytes.length + ts.length];
        System.arraycopy(randomBytes, 0, combined, 0, randomBytes.length);
        System.arraycopy(ts, 0, combined, randomBytes.length, ts.length);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(combined);
    }

    public static Session createSession(String username, String role, String ip,
                                        String userAgent, String deviceFingerprint, boolean rememberMe) {
        if (userSessionCounts.getOrDefault(username, 0) >= AppConfig.MAX_SESSIONS_PER_USER) {
            invalidateOldestUserSession(username);
        }
        String sessionId = generateSessionId();
        int timeout = rememberMe ? AppConfig.PERSISTENT_SESSION_TIMEOUT_MIN : AppConfig.DEFAULT_SESSION_TIMEOUT_MIN;
        Session s = new Session(sessionId, username, role, ip, userAgent, deviceFingerprint, rememberMe, timeout);
        sessions.put(sessionId, s);
        userSessionCounts.put(username, userSessionCounts.getOrDefault(username, 0) + 1);
        return s;
    }

    public static boolean validateSession(String sessionId, String currentIp) {
        Session s = sessions.get(sessionId);
        if (s == null) return false;
        if (s.isExpired()) { endSession(sessionId); return false; }
        // Optionally check IP match; here we only update last access
        s.updateLastAccessTime();
        return true;
    }

    public static boolean validateSessionWithRole(String sessionId, String requiredRole, String currentIp) {
        if (!validateSession(sessionId, currentIp)) return false;
        Session s = sessions.get(sessionId);
        if (s == null) return false;
        return s.getUserRole().equals(requiredRole) || s.getUserRole().equals("ADMIN");
    }

    public static Session getSession(String sessionId) {
        Session s = sessions.get(sessionId);
        if (s != null) s.updateLastAccessTime();
        return s;
    }

    public static String getUsernameFromSession(String sessionId) {
        Session s = sessions.get(sessionId);
        return s != null ? s.getUsername() : null;
    }

    public static boolean endSession(String sessionId) {
        Session s = sessions.remove(sessionId);
        if (s != null) {
            String u = s.getUsername();
            userSessionCounts.put(u, userSessionCounts.get(u) - 1);
            if (userSessionCounts.get(u) <= 0) userSessionCounts.remove(u);
            return true;
        }
        return false;
    }

    public static void invalidateAllUserSessions(String username) {
        sessions.entrySet().removeIf(e -> e.getValue().getUsername().equals(username));
        userSessionCounts.remove(username);
    }

    private static void invalidateOldestUserSession(String username) {
        Session oldest = null; String oldestId = null;
        for (Map.Entry<String, Session> e : sessions.entrySet()) {
            if (e.getValue().getUsername().equals(username)) {
                if (oldest == null || e.getValue().getCreationTime().isBefore(oldest.getCreationTime())) {
                    oldest = e.getValue(); oldestId = e.getKey();
                }
            }
        }
        if (oldestId != null) endSession(oldestId);
    }

    public static void cleanupExpiredSessions() {
        sessions.entrySet().removeIf(e -> e.getValue().isExpired());
        userSessionCounts.keySet().removeIf(u -> sessions.values().stream().noneMatch(s -> s.getUsername().equals(u)));
    }

    public static boolean extendSession(String sessionId, int minutes) {
        Session s = sessions.get(sessionId);
        if (s != null && !s.isExpired()) { s.extendSession(minutes); return true; }
        return false;
    }

    public static void setSessionAttribute(String sessionId, String key, Object value) {
        Session s = sessions.get(sessionId);
        if (s != null) s.setAttribute(key, value);
    }

    public static Object getSessionAttribute(String sessionId, String key) {
        Session s = sessions.get(sessionId);
        return s != null ? s.getAttribute(key) : null;
    }
}

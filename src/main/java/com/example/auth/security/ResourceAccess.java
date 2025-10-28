package com.example.auth.security;

import com.example.auth.session.SessionManager;
import com.example.auth.util.NetUtils;

import java.util.HashMap;
import java.util.Map;

public class ResourceAccess {
    private static final Map<String, String> RESOURCES = new HashMap<>();
    static {
        RESOURCES.put("USER_DASHBOARD", "USER");
        RESOURCES.put("ADMIN_PANEL", "ADMIN");
        RESOURCES.put("PROFILE_SETTINGS", "USER");
        RESOURCES.put("BASIC_REPORTS", "USER");
        RESOURCES.put("USER_MANAGEMENT", "ADMIN");
        RESOURCES.put("SYSTEM_CONFIG", "ADMIN");
        RESOURCES.put("SECURITY_AUDIT", "ADMIN");
    }

    public static boolean canAccessResource(String sessionId, String resourceName) {
        if (!RESOURCES.containsKey(resourceName)) {
            System.out.println("Unknown resource: " + resourceName);
            return false;
        }
        String requiredRole = RESOURCES.get(resourceName);
        return hasAccess(sessionId, requiredRole);
    }

    public static boolean hasAccess(String sessionId, String requiredRole) {
        String ip = NetUtils.getLocalIp();
        if (!SessionManager.validateSession(sessionId, ip)) {
            System.out.println("Invalid session.");
            return false;
        }
        String username = SessionManager.getUsernameFromSession(sessionId);
        String userRole = SessionManager.getSession(sessionId).getUserRole();
        if (userRole == null) return false;
        if (userRole.equals(requiredRole) || userRole.equals("ADMIN")) {
            System.out.println("Access granted: " + username + " (" + userRole + ")");
            return true;
        }
        System.out.println("Access denied: " + username + " (" + userRole + ")");
        return false;
    }

    public static void displayAccessibleResources(String sessionId) {
        String ip = NetUtils.getLocalIp();
        if (!SessionManager.validateSession(sessionId, ip)) { System.out.println("Invalid session."); return; }
        String username = SessionManager.getUsernameFromSession(sessionId);
        String role = SessionManager.getSession(sessionId).getUserRole();
        int count = 0, total = RESOURCES.size();
        System.out.println("Accessible resources for " + username + " (" + role + "):");
        for (Map.Entry<String, String> e : RESOURCES.entrySet()) {
            boolean ok = role.equals(e.getValue()) || role.equals("ADMIN");
            if (ok) count++;
            System.out.printf("%s requires %s - %s%n", e.getKey(), e.getValue(), ok ? "GRANTED" : "DENIED");
        }
        System.out.printf("Summary: %d/%d accessible%n", count, total);
    }
}

package com.example.auth.app;

import com.example.auth.auth.InMemoryUserRepository;
import com.example.auth.auth.UserService;
import com.example.auth.security.LoginAttemptTracker;
import com.example.auth.security.ResourceAccess;
import com.example.auth.session.SessionManager;
import com.example.auth.util.NetUtils;

import java.time.format.DateTimeFormatter;
import java.util.Scanner;

public class AuthenticationApp {
    public static void main(String[] args) {
        InMemoryUserRepository repo = new InMemoryUserRepository();
        UserService users = new UserService(repo);
        users.register("adminUser", "admin_secure_password", "ADMIN");
        users.register("regularUser", "user_secure_password", "USER");

        // Session cleanup thread
        Thread cleanupThread = new Thread(() -> {
            while (true) {
                try { Thread.sleep(5 * 60 * 1000); SessionManager.cleanupExpiredSessions(); }
                catch (InterruptedException e) { break; }
            }
        });
        cleanupThread.setDaemon(true);
        cleanupThread.start();

        try (Scanner scanner = new Scanner(System.in)) {
            boolean running = true;
            while (running) {
                running = runAuthenticationCycle(scanner, users);
            }
        }
        System.out.println("Thank you for using Authentication App!");
    }

    private static boolean runAuthenticationCycle(Scanner scanner, UserService users) {
        System.out.println("\n==================================================");
        System.out.println("AUTHENTICATION PORTAL");
        System.out.println("==================================================");

        System.out.print("Enter username: ");
        String username = scanner.nextLine();
        System.out.print("Enter password: ");
        String password = scanner.nextLine();

        LoginAttemptTracker.showLoginStatus(username);
        if (LoginAttemptTracker.isLocked(username)) {
            System.out.println("Account locked. Please try again later.");
            return true;
        }

        boolean authSuccess = users.authenticate(username, password);
        if (authSuccess) {
            String userRole = users.getRole(username);
            System.out.print("Remember me? (y/n): ");
            String rememberChoice = scanner.nextLine().trim().toLowerCase();
            boolean rememberMe = rememberChoice.equals("y") || rememberChoice.equals("yes");

            LoginAttemptTracker.SecurityInfo secInfo = LoginAttemptTracker.gatherSecurityInfo(username);
            String sessionId = SessionManager.createSession(
                    username,
                    userRole,
                    secInfo.ipAddress(),
                    System.getProperty("java.version"),
                    System.getProperty("os.name"),
                    rememberMe
            ).getSessionId();

            if (secInfo.location() != null) {
                SessionManager.setSessionAttribute(sessionId, "location", secInfo.location());
            }

            LoginAttemptTracker.resetFailedAttempts(username);
            LoginAttemptTracker.trackLoginAttempt(username, true, sessionId);

            System.out.println("Welcome " + username + "! Role: " + userRole);
            return showUserMenu(scanner, sessionId, username, userRole);
        } else {
            System.out.println("Authentication failed.");
            LoginAttemptTracker.trackLoginAttempt(username, false, null);
            if (LoginAttemptTracker.isLocked(username)) {
                System.out.println("Account locked due to multiple failed attempts.");
            } else {
                LoginAttemptTracker.showLoginStatus(username);
            }
            return true;
        }
    }

    private static boolean showUserMenu(Scanner scanner, String sessionId, String username, String userRole) {
        while (true) {
            SessionManager.Session session = SessionManager.getSession(sessionId);
            if (session == null || session.isExpired()) {
                System.out.println("Session expired. Please login again.");
                return true;
            }

            System.out.println("\n------------------------------");
            System.out.println("DASHBOARD - " + username + " (" + userRole + ")");
            System.out.println("------------------------------");
            System.out.println("1. Access Resources");
            System.out.println("2. View Session Details");
            System.out.println("3. Logout");
            System.out.println("4. Exit Application");
            System.out.print("Choose option: ");

            String choice = scanner.nextLine();
            switch (choice) {
                case "1":
                    accessResources(scanner, sessionId, userRole);
                    break;
                case "2":
                    System.out.println("Session ID: " + session.getSessionId());
                    System.out.println("Created: " + session.getCreationTime().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")));
                    System.out.println("Expires: " + session.getExpirationTime());
                    System.out.println("IP Address: " + session.getIpAddress());
                    Object loc = SessionManager.getSessionAttribute(sessionId, "location");
                    System.out.println("Location: " + (loc != null ? loc : "Unknown"));
                    break;
                case "3":
                    SessionManager.endSession(sessionId);
                    System.out.println("Logged out.");
                    return true;
                case "4":
                    SessionManager.endSession(sessionId);
                    System.out.println("Goodbye!");
                    return false;
                default:
                    System.out.println("Invalid option.");
            }
        }
    }

    private static void accessResources(Scanner scanner, String sessionId, String userRole) {
        while (true) {
            System.out.println("\nResources:");
            System.out.println("1. USER_DASHBOARD");
            System.out.println("2. ADMIN_PANEL");
            System.out.println("3. View All My Resources");
            System.out.println("4. Back");
            System.out.print("Choose: ");
            String rc = scanner.nextLine();
            switch (rc) {
                case "1":
                    if (SessionManager.validateSessionWithRole(sessionId, "USER", NetUtils.getLocalIp())) {
                        System.out.println("Access granted to USER_DASHBOARD");
                    }
                    break;
                case "2":
                    if (SessionManager.validateSessionWithRole(sessionId, "ADMIN", NetUtils.getLocalIp())) {
                        System.out.println("Access granted to ADMIN_PANEL");
                    }
                    break;
                case "3":
                    ResourceAccess.displayAccessibleResources(sessionId);
                    break;
                case "4":
                    return;
                default:
                    System.out.println("Invalid option.");
            }
        }
    }
}

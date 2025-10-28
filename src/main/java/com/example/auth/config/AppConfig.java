package com.example.auth.config;

public class AppConfig {
    public static final int DEFAULT_SESSION_TIMEOUT_MIN = 30;
    public static final int PERSISTENT_SESSION_TIMEOUT_MIN = 7 * 24 * 60;
    public static final int MAX_SESSIONS_PER_USER = 3;

    public static final int MAX_FAILED_ATTEMPTS = 3;
    public static final long LOCK_TIME_MS = 30_000L;

    public static final boolean ENABLE_PUBLIC_IP_LOOKUP = true; // can be toggled
    public static final boolean ENABLE_GEOIP_LOOKUP = true; // can be toggled
    public static final int HTTP_CONNECT_TIMEOUT_MS = 3000;
    public static final int HTTP_READ_TIMEOUT_MS = 3000;
}

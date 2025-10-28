# AuthenticationApp – Console-based Auth with Security Telemetry

A Java console application that demonstrates a simple authentication flow with sessions, role-based access, and security telemetry (IP, device fingerprint, and geolocation). It showcases how to track login attempts, limit failed logins, manage sessions, and display contextual security info.

## Key Features

- **User authentication**: In-memory users with roles (`ADMIN`, `USER`) via `auth/`.
- **Session management**: Create/validate/expire sessions with persistent "remember me" via `session/SessionManager.java`.
- **Role-based access**: Simple resource access checks via `security/ResourceAccess.java`.
- **Login throttling**: Failed attempt tracking and temporary lockouts via `security/LoginAttemptTracker.java`.
- **Security telemetry**:
  - **Local IP, Public IP, MAC** via `util/NetUtils.java`.
  - **Device fingerprint** via `util/DeviceUtils.java`.
  - **GeoIP location** (city/region/country) via `util/GeoUtils.java` and ip-api.com.

## Configuration

Edit `src/main/java/com/example/auth/config/AppConfig.java`:
- `ENABLE_PUBLIC_IP_LOOKUP`: Enable external public IP detection.
- `ENABLE_GEOIP_LOOKUP`: Enable GeoIP lookup for human-readable location.
- `DEFAULT_SESSION_TIMEOUT_MIN`, `PERSISTENT_SESSION_TIMEOUT_MIN`: Session timeouts.
- `MAX_FAILED_ATTEMPTS`, `LOCK_TIME_MS`: Login lockout policy.
- `HTTP_CONNECT_TIMEOUT_MS`, `HTTP_READ_TIMEOUT_MS`: Network timeouts.

## How to Run

- Requires Java 16+ (uses Java records). Tested with Java 24.
- Run the main app:

```bash
# If using Maven/Gradle, build first; else run from your IDE
java -cp target/classes com.example.auth.app.AuthenticationApp
```

Or from your IDE, run `com.example.auth.app.AuthenticationApp`.

## What You’ll See

On login, the app logs a multi-line security entry:

```
SECURITY LOG:
Login Attempt
- User: adminUser
- IP: 103.xxx.xxx.xxx
- Location: City, Region, Country
- Success: true
- Time: yyyy-MM-dd HH:mm:ss
- Device: OS:Linux|Arch:amd64|Java:24.0.1|CPU:8|RAM:1956|LocalIP:192.168.x.x|PublicIP:103.x.x.x|MAC:DC:FB:...
```

From the dashboard, "Session Details" shows `Session ID`, `Created`, `Expires`, `IP Address`, and `Location`.

## Notes

- Public IP and GeoIP require outbound HTTP access to:
  - `checkip.amazonaws.com`, `ipinfo.io`, `api.ipify.org`, `icanhazip.com`
  - `ip-api.com`
- If disabled or blocked, location will show "Unknown" and public IP "Unknown".
- MAC and NIC details may be limited in containers/VMs.

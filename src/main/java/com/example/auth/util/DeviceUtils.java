package com.example.auth.util;

import com.example.auth.config.AppConfig;
import com.example.auth.util.NetUtils;

public class DeviceUtils {
    public static String fingerprint() {
        try {
            String osName = System.getProperty("os.name");
            String osArch = System.getProperty("os.arch");
            String javaVersion = System.getProperty("java.version");
            int processors = Runtime.getRuntime().availableProcessors();
            long maxMem = Runtime.getRuntime().maxMemory() / (1024 * 1024);
            String localIp = NetUtils.getLocalIp();
            String publicIp = AppConfig.ENABLE_PUBLIC_IP_LOOKUP ? NetUtils.getPublicIp() : "Unknown";
            String mac = NetUtils.getPrimaryMacAddress();
            return "OS:" + safe(osName) + "|Arch:" + safe(osArch) + "|Java:" + safe(javaVersion) +
                    "|CPU:" + processors + "|RAM:" + maxMem +
                    "|LocalIP:" + safe(localIp) + "|PublicIP:" + safe(publicIp) + "|MAC:" + safe(mac);
        } catch (Exception e) {
            return "Unknown_Device_" + System.currentTimeMillis();
        }
    }

    private static String safe(String v) {
        return v == null ? "Unknown" : v.replace(' ', '_');
    }
}

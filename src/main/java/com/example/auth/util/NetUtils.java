package com.example.auth.util;

import com.example.auth.config.AppConfig;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URL;
import java.net.Inet4Address;
import java.net.NetworkInterface;
import java.util.Collections;
import java.util.Enumeration;

public class NetUtils {
    private static String cachedPublicIp = null;
    private static long cachedAt = 0;
    private static final long CACHE_TTL_MS = 5 * 60 * 1000; // 5 minutes

    public static String getLocalIp() {
        try {
            String ip = getFirstNonLoopbackIPv4();
            if (ip != null) return ip;
            return InetAddress.getLocalHost().getHostAddress();
        } catch (Exception e) {
            return "127.0.0.1";
        }
    }

    public static String getFirstNonLoopbackIPv4() {
        try {
            Enumeration<NetworkInterface> nics = NetworkInterface.getNetworkInterfaces();
            if (nics == null) return null;
            for (NetworkInterface nic : Collections.list(nics)) {
                if (nic == null) continue;
                if (!nic.isUp() || nic.isLoopback() || nic.isVirtual()) continue;
                Enumeration<InetAddress> addrs = nic.getInetAddresses();
                for (InetAddress addr : Collections.list(addrs)) {
                    if (addr instanceof Inet4Address && !addr.isLoopbackAddress()) {
                        return addr.getHostAddress();
                    }
                }
            }
        } catch (Exception ignored) {}
        return null;
    }

    public static String getPrimaryMacAddress() {
        try {
            Enumeration<NetworkInterface> nics = NetworkInterface.getNetworkInterfaces();
            if (nics == null) return "Unknown";
            for (NetworkInterface nic : Collections.list(nics)) {
                if (nic == null) continue;
                if (!nic.isUp() || nic.isLoopback() || nic.isVirtual()) continue;
                byte[] mac = nic.getHardwareAddress();
                if (mac != null && mac.length > 0) {
                    StringBuilder sb = new StringBuilder();
                    for (int i = 0; i < mac.length; i++) {
                        sb.append(String.format("%02X", mac[i]));
                        if (i < mac.length - 1) sb.append(":");
                    }
                    return sb.toString();
                }
            }
        } catch (Exception ignored) {}
        return "Unknown";
    }

    public static String getPublicIp() {
        if (!AppConfig.ENABLE_PUBLIC_IP_LOOKUP) return "Unknown";
        long now = System.currentTimeMillis();
        if (cachedPublicIp != null && (now - cachedAt) < CACHE_TTL_MS) return cachedPublicIp;

        String[] services = new String[]{
                "http://checkip.amazonaws.com",
                "http://ipinfo.io/ip",
                "http://api.ipify.org",
                "http://icanhazip.com"
        };
        for (String s : services) {
            try {
                URL url = new URL(s);
                HttpURLConnection conn = (HttpURLConnection) url.openConnection();
                conn.setRequestMethod("GET");
                conn.setConnectTimeout(AppConfig.HTTP_CONNECT_TIMEOUT_MS);
                conn.setReadTimeout(AppConfig.HTTP_READ_TIMEOUT_MS);
                int code = conn.getResponseCode();
                if (code == 200) {
                    try (BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream()))) {
                        String ip = br.readLine();
                        if (ip != null && !ip.trim().isEmpty()) {
                            cachedPublicIp = ip.trim();
                            cachedAt = now;
                            return cachedPublicIp;
                        }
                    }
                }
            } catch (Exception ignored) {}
        }
        return "Unknown";
    }
}


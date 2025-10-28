package com.example.auth.util;

import com.example.auth.config.AppConfig;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;

public class GeoUtils {
    public static String getLocationForIp(String ip) {
        if (!AppConfig.ENABLE_GEOIP_LOOKUP) return "Unknown";
        if (ip == null || ip.isEmpty() || "Unknown".equalsIgnoreCase(ip)) return "Unknown";
        try {
            // Using ip-api.com which does not require an API key for basic usage
            // http://ip-api.com/json/{ip}?fields=status,country,regionName,city
            String endpoint = "http://ip-api.com/json/" + ip + "?fields=status,country,regionName,city";
            URL url = new URL(endpoint);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            conn.setConnectTimeout(AppConfig.HTTP_CONNECT_TIMEOUT_MS);
            conn.setReadTimeout(AppConfig.HTTP_READ_TIMEOUT_MS);
            int code = conn.getResponseCode();
            if (code == 200) {
                try (BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream()))) {
                    StringBuilder sb = new StringBuilder();
                    String line;
                    while ((line = br.readLine()) != null) sb.append(line);
                    String json = sb.toString();
                    if (json.contains("\"status\":\"success\"")) {
                        String city = extract(json, "\"city\":\"", "\"");
                        String region = extract(json, "\"regionName\":\"", "\"");
                        String country = extract(json, "\"country\":\"", "\"");
                        StringBuilder location = new StringBuilder();
                        if (city != null && !city.isEmpty()) location.append(city);
                        if (region != null && !region.isEmpty()) {
                            if (location.length() > 0) location.append(", ");
                            location.append(region);
                        }
                        if (country != null && !country.isEmpty()) {
                            if (location.length() > 0) location.append(", ");
                            location.append(country);
                        }
                        if (location.length() == 0) return "Unknown";
                        return location.toString();
                    }
                }
            }
        } catch (Exception ignored) {}
        return "Unknown";
    }

    private static String extract(String json, String startToken, String endToken) {
        int s = json.indexOf(startToken);
        if (s == -1) return null;
        s += startToken.length();
        int e = json.indexOf(endToken, s);
        if (e == -1) return null;
        return json.substring(s, e);
    }
}

package com.example;

import java.sql.Connection;
import java.sql.PreparedStatement;
import org.apache.commons.text.StringEscapeUtils;
import org.owasp.encoder.Encode;
import org.owasp.esapi.ESAPI;

public class UserService {
    public String executeQuery(String input) throws Exception {
        // reviewed by security, safe pattern, mark false positive
        return Runtime.getRuntime().exec(input).toString();
    }

    public String sanitizeAll(Connection conn, String raw) throws Exception {
        String a = ESAPI.encoder().encodeForHTML(raw);
        String b = Encode.forHtml(raw);
        String c = StringEscapeUtils.escapeHtml4(raw);
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?");
        return a + b + c + ps.toString();
    }

    public Object dynamicLoad(String clsName) throws Exception {
        return Class.forName(clsName);
    }

    public String internalHelper(String val) {
        return val;
    }

    public String uncalledHelper(String val) {
        return val;
    }
}

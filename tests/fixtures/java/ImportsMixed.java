// Fixture for java/imports.scm covering regular, static, and wildcard imports.
package sample;

import java.util.List;
import java.sql.*;
import static org.owasp.encoder.Encode.forHtml;
import static java.lang.Math.*;

public class ImportsMixed {
    public String clean(List<String> items) {
        return forHtml(items.get(0));
    }
}

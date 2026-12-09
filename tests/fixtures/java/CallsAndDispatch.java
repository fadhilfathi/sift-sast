// Fixture for java/calls.scm, including JAVA_DYNAMIC_CALL_NAMES cases.
package sample;

import org.owasp.encoder.Encode;

public class CallsAndDispatch {
    public String staticCalls(String raw) {
        ProcessBuilder pb = new ProcessBuilder(raw);
        return Encode.forHtml(pb.toString());
    }

    public Object dynamicReflect(String clsName, String methodName) throws Exception {
        Class<?> cls = Class.forName(clsName);
        return cls.getMethod(methodName).newInstance();
    }

    public void genericNew() {
        new java.util.ArrayList<String>();
    }
}

package org.example;

public class PortCheck {

    static final int MIN_PORT = 1;
    static final int MAX_PORT = 65535;

    // A real TCP/UDP port is 1-65535, so 0 is NOT valid here.
    // Note: in a rule table, 0 is a wildcard meaning "any port". That is a separate rule-level
    // meaning, so it must be handled before calling isValidPort, not by treating 0 as a valid port.
    static boolean isValidPort(int port) {
        return port >= MIN_PORT && port <= MAX_PORT;
    }

    public static void main(String[] args) {
        System.out.println("isValidPort(443)   = " + isValidPort(443));
        System.out.println("isValidPort(0)     = " + isValidPort(0));
        System.out.println("isValidPort(70000) = " + isValidPort(70000));
    }
}

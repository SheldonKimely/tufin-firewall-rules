package org.example;

/**
 * One row of a firewall ruleset.
 *
 * Simplified simulation: addresses are compared as text prefixes, so "10." matches
 * every address that starts with "10.". A blank prefix ("") matches every address,
 * and a port of 0 means "any port".
 */
public class FirewallRule {

    static final int ANY_PORT = 0;

    private final String sourcePrefix;
    private final String destinationPrefix;
    private final int port;
    private final String action;

    public FirewallRule(String sourcePrefix, String destinationPrefix, int port, String action) {
        this.sourcePrefix = sourcePrefix;
        this.destinationPrefix = destinationPrefix;
        this.port = port;
        this.action = action;
    }

    public String getSourcePrefix() {
        return sourcePrefix;
    }

    public String getDestinationPrefix() {
        return destinationPrefix;
    }

    public int getPort() {
        return port;
    }

    public String getAction() {
        return action;
    }

    /** Returns true when this rule applies to the given flow. */
    public boolean matches(String source, String destination, int port) {
        boolean sourceMatches = source.startsWith(sourcePrefix);
        boolean destinationMatches = destination.startsWith(destinationPrefix);
        boolean portMatches = this.port == ANY_PORT || this.port == port;
        return sourceMatches && destinationMatches && portMatches;
    }
}

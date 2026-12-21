package org.example;

import java.util.ArrayList;
import java.util.List;

/**
 * An ordered list of firewall rules. The first rule that matches a flow decides
 * the outcome; if no rule matches, the flow is denied.
 */
public class RuleSet {

    static final String DEFAULT_ACTION = "DENY";

    private final List<FirewallRule> rules;

    public RuleSet(List<FirewallRule> rules) {
        this.rules = new ArrayList<>(rules);
    }

    public List<FirewallRule> getRules() {
        return List.copyOf(rules);
    }

    /** Returns the action of the first matching rule, or DENY if none matches. */
    public String decide(String source, String destination, int port) {
        for (FirewallRule rule : rules) {
            if (rule.matches(source, destination, port)) {
                return rule.getAction();
            }
        }
        return DEFAULT_ACTION;
    }

    /** The AcmeCorp ruleset, in priority order. Port 0 means any; "" means any address. */
    public static RuleSet buildAcmeRuleSet() {
        List<FirewallRule> rules = new ArrayList<>();
        rules.add(new FirewallRule("10.", "192.168.1.", 443, "ALLOW"));          // 1
        rules.add(new FirewallRule("10.0.0.50", "192.168.1.", 0, "DENY"));       // 2
        rules.add(new FirewallRule("", "", 23, "ALLOW"));                        // 3
        rules.add(new FirewallRule("203.0.113.45", "192.168.1.5", 8443, "ALLOW")); // 4
        rules.add(new FirewallRule("", "", 0, "DENY"));                          // 5
        return new RuleSet(rules);
    }

    public static void main(String[] args) {
        RuleSet acme = buildAcmeRuleSet();

        printFlow(acme, "Flow 1 (staff)",      "10.0.0.25",     "192.168.1.5",  443);
        printFlow(acme, "Flow 2 (contractor)", "10.0.0.50",     "192.168.1.5",  443);
        printFlow(acme, "Flow 3 (internet)",   "198.51.100.77", "192.168.1.10", 23);
        printFlow(acme, "Flow 4 (vendor)",     "203.0.113.45",  "192.168.1.5",  8443);
    }

    private static void printFlow(RuleSet ruleSet, String label, String source, String destination, int port) {
        String flow = source + " -> " + destination + ":" + port;
        System.out.printf("%-20s %-32s = %s%n", label, flow, ruleSet.decide(source, destination, port));
    }
}

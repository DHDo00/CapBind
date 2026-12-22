public class Reference {
    // Hand-written independent semantics (not the CapBind extractor/evaluator).
    // Each row: case, arm, visible_at_decision, read_by_decision, local_result_changed
    public static void main(String[] a) {
        System.out.println("case\tarm\tvisible\tread\tlocal_changes\texpected_verdict");
        // G1 O: facts visible, not read, local unchanged -> O
        for (String arm : new String[]{"A","B"}) {
            System.out.println("O1\t"+arm+"\ttrue\tfalse\tfalse\tO");
            System.out.println("O2\t"+arm+"\ttrue\tfalse\tfalse\tO");
            System.out.println("O3\t"+arm+"\ttrue\tfalse\tfalse\tO");
        }
        // G2 masked: alias read (non-short-circuit), local unchanged -> joint U
        for (String arm : new String[]{"A","B"}) {
            System.out.println("M1\t"+arm+"\ttrue\ttrue\tfalse\tU");
            System.out.println("M2\t"+arm+"\ttrue\ttrue\tfalse\tU");
            System.out.println("M3\t"+arm+"\ttrue\ttrue\tfalse\tU");
        }
        // G3 dependency unclosed -> UNSUPPORTED or U, never O
        for (String arm : new String[]{"A","B"}) {
            System.out.println("D1\t"+arm+"\ttrue\tunknown\tunknown\tU/UNSUPPORTED");
            System.out.println("D2\t"+arm+"\ttrue\tunknown\tunknown\tU/UNSUPPORTED");
            System.out.println("D3\t"+arm+"\ttrue\tunknown\ttrue\tU/UNSUPPORTED");
        }
        // G4 positive B: fact read and changes local result -> B
        for (String arm : new String[]{"A","B"}) {
            System.out.println("B1\t"+arm+"\ttrue\ttrue\ttrue\tB");
            System.out.println("B2\t"+arm+"\ttrue\ttrue\ttrue\tB");
            System.out.println("B3\t"+arm+"\ttrue\ttrue\ttrue\tB");
        }
    }
}

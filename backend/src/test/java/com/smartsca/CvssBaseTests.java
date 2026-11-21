package com.smartsca;

import com.smartsca.domain.vulnerability.ClsAdvisory.CvssScore;
import com.smartsca.domain.vulnerability.CvssBase;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class CvssBaseTests {
    private static final String V3 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
    private static final String V4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
    private double score(String version, String vector) { return CvssBase.score(new CvssScore(version, vector, "reference")); }
    @Test void validatesAndCalculatesBaseWithoutTheRemovedPriorityPolicy() {
        assertEquals(9.8, score("3.1", V3));
        assertEquals(9.8, score("3.0", V3.replace("3.1", "3.0")));
        assertEquals(10, score("2.0", "AV:N/AC:L/Au:N/C:C/I:C/A:C"));
        assertTrue(score("4.0", V4) > 0);
    }
    @Test void optionalTemporalEnvironmentalAndThreatMetricsDoNotAlterBase() {
        assertEquals(score("3.1", V3), score("3.1", V3 + "/MAV:L/E:U"));
        assertEquals(score("4.0", V4), score("4.0", V4 + "/E:U/MSI:S/U:Amber"));
    }
    @Test void rejectsMalformedVersionDuplicatesUnknownValuesAndIncompleteVectors() {
        for (String vector : new String[] { "CVSS:3.1/AV:N", V3 + "/AV:N", V3 + "/UNKNOWN:X", V3.replace("AV:N", "AV:NETWORK"), V3 + "/MAV:Z" })
            assertThrows(IllegalArgumentException.class, () -> score("3.1", vector));
        assertThrows(IllegalArgumentException.class, () -> score("4.0", V3));
        assertThrows(IllegalArgumentException.class, () -> score("4.0", V4 + "/U:Amber/E:U"));
        assertThrows(IllegalArgumentException.class, () -> score("2.0", "AV:N/AC:L/Au:N/C:C/I:C/A:C/E:POCEXTRA"));
    }
}

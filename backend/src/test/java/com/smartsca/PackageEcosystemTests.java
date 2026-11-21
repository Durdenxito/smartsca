package com.smartsca;

import com.smartsca.domain.component.ClsComponent;
import com.smartsca.domain.component.PackageEcosystem;
import java.util.Map;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class PackageEcosystemTests {
    @Test void normalizesPythonNamesButKeepsEcosystemsAndMavenNamesExact() {
        var python = new ClsComponent("pkg:pypi/demo-lib@1", "pypi", "Demo_Lib", "1", Map.of());
        var maven = new ClsComponent("pkg:maven/demo/lib@1", "maven", "demo:lib", "1", Map.of());
        assertEquals("demo-lib", PackageEcosystem.pythonName("Demo..__--Lib"));
        assertTrue(PackageEcosystem.matches(python, "PyPI", "DEMO.lib"));
        assertFalse(PackageEcosystem.matches(python, "Maven", "Demo_Lib"));
        assertFalse(PackageEcosystem.matches(python, "PyPI", "another"));
        assertTrue(PackageEcosystem.matches(maven, "Maven", "demo:lib"));
        assertFalse(PackageEcosystem.matches(maven, "Maven", "Demo:lib"));
        assertFalse(PackageEcosystem.matches(maven, "PyPI", "demo:lib"));
        assertEquals("Maven", PackageEcosystem.osv("maven"));
        assertEquals("PyPI", PackageEcosystem.osv("pypi"));
        assertThrows(IllegalArgumentException.class, () -> PackageEcosystem.osv("npm"));
    }
}

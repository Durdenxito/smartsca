package com.smartsca.domain.component;

import java.util.Locale;

/** Identity rules shared by OSV matching and exported evidence. */
public final class PackageEcosystem {
    private PackageEcosystem() {}
    public static String osv(String ecosystem) {
        return switch (ecosystem) {
            case "maven" -> "Maven";
            case "pypi" -> "PyPI";
            default -> throw new IllegalArgumentException("Ecosistema de paquete no admitido.");
        };
    }
    public static String pythonName(String name) { return name.toLowerCase(Locale.ROOT).replaceAll("[-_.]+", "-"); }
    public static boolean matches(ClsComponent component, String ecosystem, String name) {
        if (!osv(component.ecosystem()).equals(ecosystem)) return false;
        return component.ecosystem().equals("pypi") ? pythonName(component.name()).equals(pythonName(name)) : component.name().equals(name);
    }
}

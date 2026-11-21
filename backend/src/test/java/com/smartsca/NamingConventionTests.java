package com.smartsca;

import jakarta.persistence.Entity;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Predicate;
import org.junit.jupiter.api.Test;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.filter.OncePerRequestFilter;
import static org.junit.jupiter.api.Assertions.*;

/** Enforces role prefixes on compiled production types, including types added later. */
class NamingConventionTests {
    private static List<Class<?>> productionTypes() throws Exception {
        Path classes = Path.of(SmartScaApplication.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        try (var paths = Files.walk(classes.resolve("com/smartsca"))) {
            var types = new ArrayList<Class<?>>();
            for (Path path : paths.filter(path -> path.toString().endsWith(".class"))
                    .filter(path -> !path.getFileName().toString().contains("$")
                        && !path.getFileName().toString().equals("package-info.class")).toList()) {
                String name = classes.relativize(path).toString().replace('\\', '.').replace('/', '.').replaceFirst("\\.class$", "");
                types.add(Class.forName(name, false, SmartScaApplication.class.getClassLoader()));
            }
            return List.copyOf(types);
        }
    }

    private static void checkPrefix(Predicate<Class<?>> role, String prefix) throws Exception {
        var types = productionTypes().stream().filter(role).toList();
        assertFalse(types.isEmpty(), "The role must have production types to check");
        assertAll(types.stream().map(type -> () -> assertTrue(type.getSimpleName().matches(prefix + "[A-Z].*"),
            () -> type.getName() + " must use " + prefix + " followed by an uppercase letter")));
    }

    @Test void entitiesUseCls() throws Exception {
        checkPrefix(type -> type.isAnnotationPresent(Entity.class)
            || (type.getPackageName().startsWith("com.smartsca.domain") && type.isRecord()
                && Arrays.stream(type.getRecordComponents()).anyMatch(field -> field.getName().equals("id") || field.getName().equals("purl"))), "Cls");
    }

    @Test void applicationAndDomainServicesUseServicio() throws Exception {
        checkPrefix(type -> type.getPackageName().equals("com.smartsca.application.service")
            || type.getSimpleName().endsWith("Correlator"), "Servicio");
    }

    @Test void httpControllersUseControlador() throws Exception {
        checkPrefix(type -> type.isAnnotationPresent(RestController.class) || type.isAnnotationPresent(RestControllerAdvice.class), "Controlador");
    }

    @Test void portsUseIAndRemainInterfaces() throws Exception {
        var ports = productionTypes().stream().filter(type -> type.getPackageName().startsWith("com.smartsca.application.port.")).toList();
        assertFalse(ports.isEmpty());
        assertAll(ports.stream().map(type -> () -> {
            assertTrue(type.isInterface(), () -> type.getName() + " must remain an interface");
            assertTrue(type.getSimpleName().matches("I[A-Z].*"), () -> type.getName() + " must use the I prefix");
        }));
    }

    @Test void boundaryAdaptersUseI() throws Exception {
        checkPrefix(type -> type.getPackageName().startsWith("com.smartsca.adapter.")
            && (Arrays.stream(type.getInterfaces()).anyMatch(port -> port.getPackageName().startsWith("com.smartsca.application.port."))
                || type.getSimpleName().endsWith("Adapter") || type.getSimpleName().endsWith("JsonClient")
                || OncePerRequestFilter.class.isAssignableFrom(type) || type.getPackageName().endsWith(".job")), "I");
    }
}

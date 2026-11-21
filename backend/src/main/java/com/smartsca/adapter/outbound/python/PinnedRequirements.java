package com.smartsca.adapter.outbound.python;

import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Pattern;

/** Deliberately bounded subset of pip requirements; never executes pip or project code. */
public final class PinnedRequirements {
    public static final int MAX_BYTES = 256 * 1024;
    public static final String FILE_NAME = "requirements.txt";
    private static final Pattern NAME = Pattern.compile("[a-z\\d](?:[a-z\\d._-]{0,126}[a-z\\d])?", Pattern.CASE_INSENSITIVE);
    private static final Pattern VERSION = Pattern.compile("\\d++(?:\\.\\d++)*+(?:(?:a|b|rc)\\d++)?(?:\\.post\\d++)?(?:\\.dev\\d++)?", Pattern.CASE_INSENSITIVE);
    private PinnedRequirements() {}
    public static String normalize(String name) { return com.smartsca.domain.component.PackageEcosystem.pythonName(name); }
    public static Map<String, String> parse(byte[] bytes) {
        if (bytes.length > MAX_BYTES) throw new IllegalArgumentException("requirements.txt supera 256 KiB.");
        String text;
        try { text = StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bytes)).toString(); }
        catch (java.nio.charset.CharacterCodingException error) { throw new IllegalArgumentException("requirements.txt debe ser UTF-8."); }
        if (text.startsWith("\uFEFF")) text = text.substring(1);
        var result = new TreeMap<String, String>();
        int number = 0;
        for (String raw : text.split("\\R", -1)) {
            number++;
            String line = content(raw);
            if (line.isEmpty() || line.startsWith("#")) continue;
            var pin = pin(line, number);
            if (result.putIfAbsent(pin.getKey(), pin.getValue()) != null) throw new IllegalArgumentException("Paquete repetido en requirements.txt: " + pin.getKey());
            if (result.size() > 1000) throw new IllegalArgumentException("Máximo 1000 paquetes Python declarados.");
        }
        if (result.isEmpty()) throw new IllegalArgumentException("requirements.txt no contiene dependencias con versiones exactas.");
        return Collections.unmodifiableMap(result);
    }
    private static String content(String raw) {
        int comment = raw.indexOf('#');
        return (comment >= 0 && (comment == 0 || Character.isWhitespace(raw.charAt(comment - 1)))
            ? raw.substring(0, comment) : raw).strip();
    }
    private static Map.Entry<String, String> pin(String line, int number) {
        int separator = line.indexOf("==");
        if (line.length() > 1024 || separator < 1) throw invalidLine(number);
        String name = line.substring(0, separator).strip();
        String version = line.substring(separator + 2).strip();
        if (!NAME.matcher(name).matches() || !VERSION.matcher(version).matches()) throw invalidLine(number);
        return Map.entry(normalize(name), version.toLowerCase(Locale.ROOT));
    }
    private static IllegalArgumentException invalidLine(int number) {
        return new IllegalArgumentException("requirements.txt, línea " + number + ": usa paquete==versión exacta. Rangos, extras, marcadores, URLs, opciones e inclusiones no están admitidos en este MVP.");
    }
}

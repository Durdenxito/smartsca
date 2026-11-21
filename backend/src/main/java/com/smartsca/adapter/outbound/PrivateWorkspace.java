package com.smartsca.adapter.outbound;

import java.nio.file.*;
import java.nio.file.attribute.*;
import java.util.*;

/** Owner-only temporary workspace shared by dependency adapters. */
public final class PrivateWorkspace {
    private PrivateWorkspace() {}
    public static Path create() throws java.io.IOException {
        var filesystem = FileSystems.getDefault();
        FileAttribute<?> permissions;
        List<AclEntry> acl = null;
        if (filesystem.supportedFileAttributeViews().contains("posix")) {
            permissions = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"));
        } else if (filesystem.supportedFileAttributeViews().contains("acl")) {
            var owner = filesystem.getUserPrincipalLookupService().lookupPrincipalByName(System.getProperty("user.name"));
            var entries = List.of(AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(owner)
                .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                .setFlags(AclEntryFlag.FILE_INHERIT, AclEntryFlag.DIRECTORY_INHERIT).build());
            acl = entries;
            permissions = new FileAttribute<List<AclEntry>>() {
                public String name() { return "acl:acl"; }
                public List<AclEntry> value() { return entries; }
            };
        } else throw new java.io.IOException("El sistema de archivos no permite aislar el directorio de análisis.");
        Path workspace = Files.createTempDirectory("smartsca-analysis-", permissions);
        try {
            // Windows may inherit additional grants at creation; remove them before writing any project data.
            if (acl != null) Files.getFileAttributeView(workspace, AclFileAttributeView.class).setAcl(acl);
            return workspace;
        } catch (java.io.IOException | RuntimeException error) {
            Files.deleteIfExists(workspace);
            throw error;
        }
    }
}

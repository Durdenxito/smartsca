package com.smartsca.adapter.outbound.maven;

import java.nio.file.Files;
import java.nio.file.attribute.*;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class WorkspacePermissionsTests {
    @Test void workspaceIsPrivateBeforeProjectDataAndCanBeRemoved() throws Exception {
        var workspace = IMavenDependencyResolver.createWorkspace();
        try {
            assertFalse(Files.isSymbolicLink(workspace));
            var posix = Files.getFileAttributeView(workspace, PosixFileAttributeView.class);
            if (posix != null) assertEquals(PosixFilePermissions.fromString("rwx------"), posix.readAttributes().permissions());
            else {
                var view = Files.getFileAttributeView(workspace, AclFileAttributeView.class);
                assertNotNull(view);
                assertEquals(1, view.getAcl().size());
                var entry = view.getAcl().getFirst();
                assertEquals(AclEntryType.ALLOW, entry.type());
                assertEquals(Files.getOwner(workspace), entry.principal());
                assertTrue(entry.flags().contains(AclEntryFlag.FILE_INHERIT));
                assertTrue(entry.flags().contains(AclEntryFlag.DIRECTORY_INHERIT));
            }
            Files.writeString(workspace.resolve("probe"), "private");
            Files.delete(workspace.resolve("probe"));
        } finally { Files.delete(workspace); }
        assertFalse(Files.exists(workspace));
    }
}

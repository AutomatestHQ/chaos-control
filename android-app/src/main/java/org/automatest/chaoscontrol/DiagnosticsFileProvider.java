package org.automatest.chaoscontrol;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Minimal non-exported ContentProvider (zero AndroidX) serving redacted diagnostic
 * bundle files stored strictly inside {@code cacheDir/diag/}.
 */
public final class DiagnosticsFileProvider extends ContentProvider {
    static final String AUTHORITY = "org.automatest.chaoscontrol.diagnostics";
    static final String DIAG_DIR_NAME = "diag";
    static final String MIME_TYPE = "text/plain";
    static final Pattern ALLOWED_NAME_PATTERN =
            Pattern.compile("^chaos-control-diag-[0-9A-Za-z_-]{1,64}\\.txt$");
    static final long MAX_FILE_AGE_MS = 24L * 60L * 60L * 1000L;
    static final int MAX_RETAINED_FILES = 5;

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String[] DEFAULT_PROJECTION = {
            OpenableColumns.DISPLAY_NAME,
            OpenableColumns.SIZE
    };

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public Cursor query(
            Uri uri,
            String[] projection,
            String selection,
            String[] selectionArgs,
            String sortOrder
    ) {
        File target;
        try {
            target = resolveConfinedFile(uri);
        } catch (SecurityException | FileNotFoundException e) {
            return new MatrixCursor(projection != null ? projection : DEFAULT_PROJECTION, 0);
        }
        String[] cols = (projection != null && projection.length > 0)
                ? projection
                : DEFAULT_PROJECTION;
        MatrixCursor cursor = new MatrixCursor(cols, 1);
        Object[] row = new Object[cols.length];
        for (int i = 0; i < cols.length; i++) {
            if (OpenableColumns.DISPLAY_NAME.equals(cols[i])) {
                row[i] = target.getName();
            } else if (OpenableColumns.SIZE.equals(cols[i])) {
                row[i] = target.length();
            } else {
                row[i] = null;
            }
        }
        cursor.addRow(row);
        return cursor;
    }

    @Override
    public String getType(Uri uri) {
        try {
            resolveConfinedFile(uri);
            return MIME_TYPE;
        } catch (SecurityException | FileNotFoundException e) {
            return null;
        }
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        if (!"r".equals(mode)) {
            throw new SecurityException("Only read-only mode ('r') is permitted");
        }
        File target = resolveConfinedFile(uri);
        return ParcelFileDescriptor.open(target, ParcelFileDescriptor.MODE_READ_ONLY);
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        throw new UnsupportedOperationException("Read-only diagnostics provider");
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException("Read-only diagnostics provider");
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException("Read-only diagnostics provider");
    }

    private File resolveConfinedFile(Uri uri) throws FileNotFoundException {
        Context ctx = getContext();
        if (ctx == null || uri == null) {
            throw new SecurityException("Missing context or URI");
        }
        if (!"content".equals(uri.getScheme()) || !AUTHORITY.equals(uri.getAuthority())) {
            throw new SecurityException("Invalid URI authority");
        }
        List<String> segments = uri.getPathSegments();
        if (segments == null || segments.size() != 1) {
            throw new SecurityException("Invalid diagnostics URI path");
        }
        String fileName = segments.get(0);
        return resolveConfinedDiagFile(new File(ctx.getCacheDir(), DIAG_DIR_NAME), fileName);
    }

    static File resolveConfinedDiagFile(File diagDir, String rawName) throws FileNotFoundException {
        if (diagDir == null || rawName == null || !ALLOWED_NAME_PATTERN.matcher(rawName).matches()) {
            throw new SecurityException("Disallowed diagnostics filename");
        }
        File target = new File(diagDir, rawName);
        try {
            File canonicalDir = diagDir.getCanonicalFile();
            Path targetPath = target.toPath();
            if (Files.isSymbolicLink(targetPath)) {
                throw new SecurityException("Symlinks are forbidden");
            }
            if (!Files.isRegularFile(targetPath, LinkOption.NOFOLLOW_LINKS)) {
                throw new FileNotFoundException("Diagnostics file not found");
            }
            File canonicalTarget = target.getCanonicalFile();
            if (!canonicalTarget.toPath().startsWith(canonicalDir.toPath())
                    || !canonicalDir.equals(canonicalTarget.getParentFile())) {
                throw new SecurityException("Canonical path escapes diagnostics directory");
            }
            return canonicalTarget;
        } catch (IOException ioe) {
            throw new FileNotFoundException("Unable to resolve diagnostics file");
        }
    }

    static Uri writeDiagnosticsFileAndCleanup(Context ctx, String content) throws IOException {
        if (ctx == null) {
            throw new IOException("Context is null");
        }
        File diagDir = new File(ctx.getCacheDir(), DIAG_DIR_NAME);
        File outFile = writeAndPruneDiagFile(diagDir, content, System.currentTimeMillis());
        return Uri.parse("content://" + AUTHORITY + "/" + outFile.getName());
    }

    static File writeAndPruneDiagFile(File diagDir, String content, long nowMs) throws IOException {
        if (diagDir == null) {
            throw new IOException("Diagnostics cache directory is null");
        }
        if (!diagDir.exists() && !diagDir.mkdirs()) {
            throw new IOException("Unable to create diagnostics cache directory");
        }
        cleanupStaleFiles(diagDir, nowMs, MAX_RETAINED_FILES - 1);

        byte[] rnd = new byte[4];
        File outFile = null;
        String fileName = null;
        for (int attempt = 0; attempt < 64; attempt++) {
            RANDOM.nextBytes(rnd);
            String hex = String.format(
                    Locale.ROOT,
                    "%02x%02x%02x%02x",
                    rnd[0] & 0xFF,
                    rnd[1] & 0xFF,
                    rnd[2] & 0xFF,
                    rnd[3] & 0xFF
            );
            String candidateName = "chaos-control-diag-" + nowMs + "-" + hex + ".txt";
            if (!ALLOWED_NAME_PATTERN.matcher(candidateName).matches()) {
                throw new IOException("Generated diagnostics filename failed validation");
            }
            File candidateFile = new File(diagDir, candidateName);
            if (candidateFile.createNewFile()) {
                outFile = candidateFile;
                fileName = candidateName;
                break;
            }
        }
        if (outFile == null || fileName == null) {
            throw new IOException("Unable to allocate unique diagnostics file");
        }
        String safeContent = content == null ? "" : content;
        try {
            Files.write(outFile.toPath(), safeContent.getBytes(StandardCharsets.UTF_8));
        } catch (IOException writeErr) {
            // Do not leave empty orphan file behind if write fails.
            //noinspection ResultOfMethodCallIgnored
            outFile.delete();
            throw writeErr;
        }
        return outFile;
    }

    static void cleanupStaleFiles(File diagDir, long nowMs, int keepMax) {
        if (diagDir == null || !diagDir.isDirectory()) {
            return;
        }
        File[] raw = diagDir.listFiles();
        if (raw == null || raw.length == 0) {
            return;
        }
        List<File> kept = new ArrayList<>();
        for (File f : raw) {
            if (f == null) {
                continue;
            }
            Path p = f.toPath();
            if (Files.isSymbolicLink(p)) {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                }
                continue;
            }
            if (!Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
                continue;
            }
            if (!ALLOWED_NAME_PATTERN.matcher(f.getName()).matches()) {
                continue;
            }
            if (nowMs - f.lastModified() > MAX_FILE_AGE_MS) {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                }
                continue;
            }
            kept.add(f);
        }
        if (kept.size() <= keepMax) {
            return;
        }
        File[] arr = kept.toArray(new File[0]);
        Arrays.sort(arr, Comparator.comparingLong(File::lastModified).reversed());
        int start = Math.max(0, keepMax);
        for (int i = start; i < arr.length; i++) {
            try {
                Files.deleteIfExists(arr[i].toPath());
            } catch (IOException ignored) {
            }
        }
    }
}

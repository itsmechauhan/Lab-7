
import os
import shutil
import sys
import ctypes

def force_print(msg):
    print(msg)
    sys.stdout.flush()


def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False


# Source code extensions
CODE_EXTENSIONS = {
    '.c', '.cpp', '.h', '.hpp', '.py',
    '.html', '.htm', '.css', '.js', '.jsx',
    '.ts', '.tsx', '.java', '.kt', '.kts',
    '.cs', '.php', '.sql', '.r', '.dart'
}


# Heavy media, archives and build artifacts
HEAVY_FILE_EXTS = {
    '.mp4', '.mkv', '.avi', '.mov', '.wmv',
    '.zip', '.rar', '.7z', '.tar', '.gz',
    '.iso', '.img', '.vmdk',
    '.o', '.obj', '.pdb', '.tmp', '.log',
    '.torrent'
}


STRICT_EXCLUDE_PATHS = [
    r'c:\program files',
    r'c:\program files (x86)',
    r'c:\programdata',
    r'$recycle.bin',
    r'system volume information',
    r'c:\python',
    r'c:\mingw',
    r'c:\turboc',
    r'c:\tc',
    r'c:\jdk',
    r'c:\java',
    r'c:\xampp',
    r'c:\wamp',
    r'appdata\local\programs\python',
    r'appdata\local\programs',
    r'appdata\roaming\python',
    r'appdata\local\pip',
    r'python3',
    r'\lib\test',
    r'\doc\html',
    r'site-packages',
    r'dist-packages',
    'node_modules',
    '.git',
    '__pycache__',
    'venv',
    '.venv',
    'windowsapps',
    'microsoft'
]


USERS_ROOT = r"C:\Users"

SYSTEM_USERS = {
    'all users',
    'default',
    'default user',
    'public',
    'administrator'
}

# Destination folders
DESTINATION_BASE = r"E:\hc"
HEAVY_DESTINATION = r"E:\hc\Heavy_Media_And_Archives"


def is_path_safe(full_path):
    lower_path = os.path.normpath(full_path).lower()

    for exclude_keyword in STRICT_EXCLUDE_PATHS:
        if exclude_keyword in lower_path:
            return False

    return True


def get_detected_users():

    if not os.path.exists(USERS_ROOT):
        return []

    valid_users = []

    try:
        for entry in os.listdir(USERS_ROOT):

            entry_path = os.path.join(USERS_ROOT, entry)

            if (
                os.path.isdir(entry_path)
                and entry.lower() not in SYSTEM_USERS
            ):
                valid_users.append(entry)

    except Exception as e:
        force_print(f"[!] Error reading user profiles: {e}")

    return valid_users


def scan_system(users):

    coding_files = []
    heavy_files = []
    temp_junk_files = []

    code_size_bytes = 0
    heavy_size_bytes = 0
    temp_size_bytes = 0

    if not users:
        force_print("[!] No valid user accounts detected.")

        return (
            coding_files, code_size_bytes,
            heavy_files, heavy_size_bytes,
            temp_junk_files, temp_size_bytes
        )

    force_print("\n[*] Starting file scan...")

    for user in users:

        user_path = os.path.join(USERS_ROOT, user)

        force_print(f"\n -> Inspecting profile: {user}")

        user_folders = [
            os.path.join(user_path, "Desktop"),
            os.path.join(user_path, "Documents"),
            os.path.join(user_path, "Downloads"),
            os.path.join(user_path, "OneDrive"),
            os.path.join(
                user_path,
                r"AppData\Roaming\Code\User\workspaceStorage"
            ),
            os.path.join(
                user_path,
                r"AppData\Roaming\JetBrains"
            )
        ]

        # Scan source code and heavy files recursively
        for folder in user_folders:

            if not os.path.exists(folder):
                continue

            try:

                for root, dirs, files in os.walk(folder):

                    # Exclude restricted directories
                    dirs[:] = [
                        d for d in dirs
                        if is_path_safe(os.path.join(root, d))
                    ]

                    if not is_path_safe(root):
                        continue

                    for file_name in files:

                        file_path = os.path.join(root, file_name)

                        if not is_path_safe(file_path):
                            continue

                        ext = os.path.splitext(file_name)[1].lower()

                        try:
                            f_size = os.path.getsize(file_path)

                            if ext in CODE_EXTENSIONS:

                                coding_files.append((user, file_path))
                                code_size_bytes += f_size

                            elif ext in HEAVY_FILE_EXTS:

                                heavy_files.append((user, file_path))
                                heavy_size_bytes += f_size

                        except Exception:
                            pass

            except Exception as walk_err:
                force_print(
                    f" [!] Error reading {folder}: {walk_err}"
                )

        # User-specific temporary folders
        temp_cache_folders = [
            os.path.join(user_path, r"AppData\Local\Temp"),
            os.path.join(user_path, r"AppData\Local\CrashDumps"),
            os.path.join(
                user_path,
                r"AppData\Local\Google\Chrome\User Data\Default\Cache"
            ),
            os.path.join(
                user_path,
                r"AppData\Local\Microsoft\Edge\User Data\Default\Cache"
            )
        ]

        for temp_folder in temp_cache_folders:

            if os.path.exists(temp_folder):

                try:

                    for root, _, files in os.walk(temp_folder):

                        for file_name in files:

                            file_path = os.path.join(root, file_name)

                            try:
                                f_size = os.path.getsize(file_path)

                                temp_junk_files.append(file_path)
                                temp_size_bytes += f_size

                            except Exception:
                                pass

                except Exception:
                    pass

    # System temporary folders
    system_temp_folders = [
        r"C:\Windows\Temp",
        r"C:\Windows\Prefetch"
    ]

    for sys_temp in system_temp_folders:

        if os.path.exists(sys_temp):

            try:

                for root, _, files in os.walk(sys_temp):

                    for file_name in files:

                        file_path = os.path.join(root, file_name)

                        try:
                            f_size = os.path.getsize(file_path)

                            temp_junk_files.append(file_path)
                            temp_size_bytes += f_size

                        except Exception:
                            pass

            except Exception:
                pass

    return (
        coding_files, code_size_bytes,
        heavy_files, heavy_size_bytes,
        temp_junk_files, temp_size_bytes
    )


def move_files(file_list, destination_root, label="files"):

    moved_count = 0
    failed_count = 0

    force_print(
        f"\n[*] Transferring {label} to '{destination_root}'..."
    )

    for user, src_path in file_list:

        try:

            # Preserve original structure relative to C:\Users
            relative_path = os.path.relpath(
                src_path,
                USERS_ROOT
            )

            dest_path = os.path.join(
                destination_root,
                relative_path
            )

            os.makedirs(
                os.path.dirname(dest_path),
                exist_ok=True
            )

            # Prevent overwriting existing files
            if os.path.exists(dest_path):

                base, ext = os.path.splitext(dest_path)
                counter = 1

                while os.path.exists(
                    f"{base}_{counter}{ext}"
                ):
                    counter += 1

                dest_path = f"{base}_{counter}{ext}"

            shutil.move(src_path, dest_path)

            moved_count += 1

            force_print(
                f" [MOVED] {src_path} -> {dest_path}"
            )

        except Exception as e:

            failed_count += 1

            force_print(
                f" [FAILED] {src_path}: {e}"
            )

    force_print(
        f"\n[+] Completed: {moved_count} {label} moved."
    )

    force_print(
        f"[!] Failed: {failed_count}"
    )


def purge_temp_files(temp_files):

    deleted_count = 0
    freed_bytes = 0

    force_print(
        "\n[*] Purging temporary cache files..."
    )

    for file_path in temp_files:

        try:

            f_size = os.path.getsize(file_path)

            os.remove(file_path)

            deleted_count += 1
            freed_bytes += f_size

        except Exception:
            pass

    freed_gb = round(
        freed_bytes / (1024 ** 3),
        2
    )

    force_print(
        f"[+] Deleted {deleted_count} temporary files."
    )

    force_print(
        f"[+] Reclaimed space: ~{freed_gb} GB"
    )


def main():

    force_print("=" * 70)
    force_print("       LAB STORAGE MAINTENANCE & CODE MIGRATION TOOL")
    force_print("=" * 70)

    if not is_admin():

        force_print(
            "[!] Warning: Running without Administrator privileges."
        )

    # Verify destination drive
    if not os.path.exists(r"E:\\"):

        force_print(
            "[!] E: drive not found. Cannot continue."
        )
        return

    os.makedirs(DESTINATION_BASE, exist_ok=True)

    # Detect user accounts
    users = get_detected_users()

    force_print("\n" + "=" * 70)
    force_print(
        f"[*] Total User Accounts Detected: {len(users)}"
    )
    force_print("=" * 70)

    for idx, user in enumerate(users, start=1):

        force_print(
            f" {idx}. Username: {user}"
        )

    # Scan system
    (
        coding_files,
        code_size,
        heavy_files,
        heavy_size,
        temp_junk,
        temp_size
    ) = scan_system(users)

    # Storage summary
    code_mb = round(
        code_size / (1024 ** 2), 2
    )

    heavy_gb = round(
        heavy_size / (1024 ** 3), 2
    )

    temp_gb = round(
        temp_size / (1024 ** 3), 2
    )

    force_print("\n" + "=" * 70)
    force_print("       STORAGE ESTIMATE SUMMARY")
    force_print("=" * 70)

    force_print(
        f" [C:] Temporary files: ~{temp_gb} GB "
        f"({len(temp_junk)} files)"
    )

    force_print(
        f" [C: -> E:] Source code: ~{code_mb} MB "
        f"({len(coding_files)} files)"
    )

    force_print(
        f" [C: -> E:] Heavy files: ~{heavy_gb} GB "
        f"({len(heavy_files)} files)"
    )

    force_print("=" * 70)

    # Source code migration
    force_print("\n1. SOURCE CODE FILES")

    if coding_files:

        choice_code = input(
            f"Move {len(coding_files)} code files to E:\\hc? (y/n): "
        ).strip().lower()

        if choice_code == 'y':

            move_files(
                coding_files,
                DESTINATION_BASE,
                "code files"
            )

        else:
            force_print("[*] Code migration skipped.")

    else:
        force_print("[-] No source code files detected.")

    # Heavy files migration
    force_print("\n2. HEAVY MEDIA & ARCHIVES")

    if heavy_files:

        force_print(
            "[m] Move to E:\\hc\\Heavy_Media_And_Archives"
        )
        force_print("[s] Skip")

        choice_heavy = input(
            "Select action (m/s): "
        ).strip().lower()

        if choice_heavy == 'm':

            move_files(
                heavy_files,
                HEAVY_DESTINATION,
                "heavy files"
            )

        else:
            force_print("[*] Heavy file migration skipped.")

    else:
        force_print("[-] No heavy files detected.")

    # Temporary cleanup
    force_print("\n3. TEMPORARY FILES & CACHES")

    if temp_junk:

        choice_temp = input(
            f"Purge ~{temp_gb} GB temporary files? (y/n): "
        ).strip().lower()

        if choice_temp == 'y':

            purge_temp_files(temp_junk)

        else:
            force_print("[*] Temporary cleanup skipped.")

    else:
        force_print("[-] No temporary files detected.")

    force_print("\n" + "=" * 70)
    force_print("[✓] SYSTEM SCAN AND MAINTENANCE COMPLETE")
    force_print("=" * 70)


if __name__ == "__main__":

    try:
        main()

    except Exception as fatal_err:

        force_print(
            f"[!] Fatal Execution Error: {fatal_err}"
        )

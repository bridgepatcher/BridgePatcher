"""
utilities.py: Supporting functions for file handling during root volume patching
"""

import logging
import subprocess

from pathlib import Path

from ..patchsets.base import PatchType

from ...volume  import generate_copy_arguments
from ...support import subprocess_wrapper


def install_new_file(source_folder: Path, destination_folder: Path, file_name: str, method: PatchType) -> None:
    """
    Installs a new file to the destination folder

    File handling logic:
    - PatchType.MERGE_* are merged with the destination folder
    - Other files are deleted and replaced

    Parameters:
        source_folder      (Path): Path to the source folder
        destination_folder (Path): Path to the destination folder
        file_name           (str): Name of the file to install
    """

    file_name_str = str(file_name)
    source_path = Path(source_folder) / file_name_str
    dest_dir = Path(destination_folder)
    dest_path = dest_dir / file_name_str

    # Ensure destination directory exists on target volume (e.g. /usr/local/lib).
    # Failing to create it must abort patching rather than silently skipping files.
    if not dest_dir.exists():
        subprocess_wrapper.run_as_root_and_verify(
            ["/bin/mkdir", "-p", str(dest_dir)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        fix_permissions(str(dest_dir))

    if not dest_dir.exists():
        raise FileNotFoundError(f"Cannot locate destination directory {dest_dir} for {file_name_str}")

    if method in [PatchType.MERGE_SYSTEM_VOLUME, PatchType.MERGE_DATA_VOLUME]:
        # merge with rsync
        logging.info(f"  - Installing: {file_name_str}")
        # Verified: a failed merge must abort patching before the snapshot is
        # sealed, otherwise the Mac boots a half-installed framework.
        subprocess_wrapper.run_as_root_and_verify(
            ["/usr/bin/rsync", "-r", "-i", "-a", str(source_path), f"{dest_dir}/"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        fix_permissions(str(dest_path))
    else:
        if dest_path.exists() or dest_path.is_symlink():
            logging.info(f"  - Found existing {file_name_str}, overwriting...")
            rm_args = ["/bin/rm", "-R", str(dest_path)] if (dest_path.is_dir() and not dest_path.is_symlink()) else ["/bin/rm", str(dest_path)]
            subprocess_wrapper.run_as_root_and_verify(rm_args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        else:
            logging.info(f"  - Installing: {file_name_str}")
        subprocess_wrapper.run_as_root_and_verify(
            generate_copy_arguments(str(source_path), str(dest_dir)),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        fix_permissions(str(dest_path))


def remove_file(destination_folder: Path, file_name: str) -> None:
    """
    Removes a file from the destination folder

    Parameters:
        destination_folder (Path): Path to the destination folder
        file_name           (str): Name of the file to remove
    """

    dest_path = Path(destination_folder) / str(file_name)
    if dest_path.exists() or dest_path.is_symlink():
        logging.info(f"  - Removing: {file_name}")
        if dest_path.is_dir() and not dest_path.is_symlink():
            subprocess_wrapper.run_as_root_and_verify(["/bin/rm", "-R", str(dest_path)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        else:
            subprocess_wrapper.run_as_root_and_verify(["/bin/rm", str(dest_path)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


def fix_permissions(destination_file: Path) -> None:
    """
    Fix file permissions for a given file or directory
    """

    dest_path = Path(destination_file)
    # required for launchd
    mode = "644" if dest_path.parent.name == "LaunchDaemons" and dest_path.suffix == ".plist" else "755"
    if dest_path.is_symlink():
        chmod_args = ["/bin/chmod", "-h", mode, str(dest_path)]
        chown_args = ["/usr/sbin/chown", "-h", "root:wheel", str(dest_path)]
    elif dest_path.is_dir():
        chmod_args = ["/bin/chmod", "-Rf", mode, str(dest_path)]
        chown_args = ["/usr/sbin/chown", "-Rf", "root:wheel", str(dest_path)]
    else:
        chmod_args = ["/bin/chmod", mode, str(dest_path)]
        chown_args = ["/usr/sbin/chown", "root:wheel", str(dest_path)]
    subprocess_wrapper.run_as_root_and_verify(chmod_args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    subprocess_wrapper.run_as_root_and_verify(chown_args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

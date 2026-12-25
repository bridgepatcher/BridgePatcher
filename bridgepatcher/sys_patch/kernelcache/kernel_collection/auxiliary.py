"""
auxiliary.py: Auxiliary Kernel Collection management
"""

import logging
import subprocess

from ..base.cache import BaseKernelCache
from ....support  import subprocess_wrapper


class AuxiliaryKernelCollection(BaseKernelCache):

    def __init__(self, mount_location: str) -> None:
        self.mount_location = mount_location


    def _kmutil_arguments(self) -> list[str]:
        args = ["/usr/bin/kmutil", "create", "--allow-missing-kdk"]

        args.append("--new")
        args.append("aux")

        args.append("--boot-path")
        args.append(f"{self.mount_location}/System/Library/KernelCollections/BootKernelExtensions.kc")

        args.append("--system-path")
        args.append(f"{self.mount_location}/System/Library/KernelCollections/SystemKernelExtensions.kc")

        return args


    def _force_auxiliary_usage(self) -> bool:
        """
        Force the auxiliary kernel collection to be used.

        This is required as Apple doesn't offer a public way
        to rebuild the auxiliary kernel collection. Instead deleting
        necessary files and directories will force the newly built
        collection to be used.
        """

        logging.info("- Forcing Auxiliary Kernel Collection usage")
        for daemon in ("syspolicyd", "kernelmanagerd"):
            result = subprocess_wrapper.run_as_root(
                ["/usr/bin/killall", daemon],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            if result.returncode != 0:
                combined = b""
                for stream in (result.stdout, result.stderr):
                    if isinstance(stream, bytes):
                        combined += stream
                    elif isinstance(stream, str):
                        combined += stream.encode("utf-8", errors="ignore")
                if b"no matching processes" in combined.lower():
                    logging.info(f"- {daemon} is not running, skipping killall")
                    continue
                logging.info(f"- Unable to kill {daemon}")
                subprocess_wrapper.log(result)
                return False

        for file in ["KextPolicy", "KextPolicy-shm", "KextPolicy-wal"]:
            # Use -f so absent SQLite WAL sidecars (e.g. unlinked when syspolicyd
            # checkpoints cleanly on exit) do not abort snapshot creation after
            # kmutil has already written the new AuxKC.
            result = subprocess_wrapper.run_as_root(
                ["/bin/rm", "-f", f"/private/var/db/SystemPolicyConfiguration/{file}"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            if result.returncode != 0:
                logging.info(f"- Unable to remove {file}")
                subprocess_wrapper.log(result)
                return False

        return True


    def rebuild(self) -> bool:
        logging.info("- Building new Auxiliary Kernel Collection")
        result = subprocess_wrapper.run_as_root(self._kmutil_arguments(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if result.returncode != 0:
            logging.info("- Unable to build Auxiliary Kernel Collection")
            subprocess_wrapper.log(result)
            return False

        if self._force_auxiliary_usage() is False:
            return False

        return True


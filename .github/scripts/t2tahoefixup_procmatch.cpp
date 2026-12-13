// t2tahoefixup_procmatch.cpp: host-side harness for check_t2tahoefixup_panics.py.
//
// Compiled together with src/t2_manifest.cpp of the T2TahoeFixup release that
// BridgePatcher bundles, so the decisions below are made by the kext's own code,
// not by a copy of it. Reads one process name per line on stdin and prints, tab
// separated:
//
//   apboard   1 = gets a spoofed ApBoardID/HardwareModel (BORD) from NVRAM
//   manifest  1 = gets the patched BuildManifest.plist
//   alias     1 = BuildManifest paths may be aliased to the spoof target
//   name      the process name as read
//
// Nothing here talks to the kernel; it only calls pure string-matching functions.

#include "t2_manifest.hpp"

#include <stdio.h>
#include <string.h>

int main() {
	char line[1024];
	while (fgets(line, sizeof(line), stdin)) {
		line[strcspn(line, "\r\n")] = '\0';
		if (line[0] == '\0')
			continue;
		printf("%d\t%d\t%d\t%s\n",
		       t2fixup::isApBoardIdSpoofProcess(line) ? 1 : 0,
		       t2fixup::isBuildManifestPatchProcess(line) ? 1 : 0,
		       t2fixup::isVfsManifestAliasProcess(line) ? 1 : 0,
		       line);
	}
	return 0;
}

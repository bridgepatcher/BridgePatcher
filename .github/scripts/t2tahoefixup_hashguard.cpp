// t2tahoefixup_hashguard.cpp: host-side harness for check_t2tahoefixup_panics.py.
//
// Compiled together with src/t2_manifest.cpp of the T2TahoeFixup release that
// BridgePatcher bundles. Reads one path per line on stdin and prints, tab
// separated:
//
//   skipped  1 = isHashVerifiedManifestPath() says the kext leaves this
//                BuildManifest.plist alone (incremental updates hash-check it)
//   path     the path as read
//
// Nothing here talks to the kernel; it only calls a pure string function.

#include "t2_manifest.hpp"

#include <stdio.h>
#include <string.h>

int main() {
	char line[1024];
	while (fgets(line, sizeof(line), stdin)) {
		line[strcspn(line, "\r\n")] = '\0';
		if (line[0] == '\0')
			continue;
		printf("%d\t%s\n", t2fixup::isHashVerifiedManifestPath(line) ? 1 : 0, line);
	}
	return 0;
}

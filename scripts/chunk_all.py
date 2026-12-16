commit db15ee0db23754550c30a8ff3127cd390b23779d
Author: Ethan Zhang <github@yzhang.io>
Date:   Tue Dec 15 10:20:45 2026 -0800

    ci: reword two comments
    
    Signed-off-by: Ethan Zhang <github@yzhang.io>

diff --git a/.github/workflows/scan-merged-terms.yml b/.github/workflows/scan-merged-terms.yml
index d0c102c6..1bc7770e 100644
--- a/.github/workflows/scan-merged-terms.yml
+++ b/.github/workflows/scan-merged-terms.yml
@@ -12,7 +12,7 @@
 # already read the secrets through any workflow. THE REVIEWER OF A CHANGE TO THIS FILE MUST
 # READ IT.
 #
-# The pull requests to scan are the `inventory` input, not a file: the audit's scope is not
+# The pull requests to scan are the `inventory` input, not a file: the list is a run input, not
 # repository content. See the header of scripts/scan_merged_terms.py for its syntax.
 name: Scan listed pull requests for secret terms
 
diff --git a/scripts/scan_merged_terms.py b/scripts/scan_merged_terms.py
index fa3755cb..d90f7541 100755
--- a/scripts/scan_merged_terms.py
+++ b/scripts/scan_merged_terms.py
@@ -1,6 +1,6 @@
 #!/usr/bin/env python3
 # SPDX-License-Identifier: Apache-2.0
-"""Count term hits in pull requests that no leak check has covered, without printing any.
+"""Count term hits in a listed set of pull requests, without printing any.
 
 Run by .github/workflows/scan-merged-terms.yml (workflow_dispatch only). The two secret term
 lists arrive in the LEAK_LINT_TERMS and NEUTRALITY_TERMS environment variables; the pull

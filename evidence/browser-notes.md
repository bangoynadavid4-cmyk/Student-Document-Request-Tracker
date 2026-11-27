# Browser verification • P2-SA7-v2

The compiled Flutter preview was exercised in Chromium 134 on Linux with two independent signed-in sessions and a fresh local SQLite database. The student and staff passwords were generated for the test and discarded.

The student submitted a certificate. Staff verified it, started processing and released it. The owner acknowledged receipt. A second request used a certified copy. The student encountered validation for the empty payment reference, entered a fictional reference, and submitted. Staff returned it for correction during payment review. The owner corrected the reference under the original ID. The same staff account verified it again, approved the corrected reference, processed it and released it. The owner acknowledged and signed out.

The screenshots in browser/ cover sign-in, empty queue, student submission, staff verification and release, acknowledgement, mobile layout, invalid payment reference, return, and correction. Controlled browser interception exercises server-error, denied, unavailable, loading, and recovered response states. The separate HTTP tests check actual server-side permissions. These reference screenshots are from the revised build.

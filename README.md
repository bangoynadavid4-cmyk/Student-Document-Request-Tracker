# Student Document Request Tracker • Week 13

## Open the system on Windows
1. Stop the two old tracker terminals with Ctrl+C. Extract this ZIP into a new folder.
2. Open the folder containing start.py in Visual Studio Code. Double-click Start_Tracker.cmd in File Explorer, or run **py -3 start.py** in the VS Code terminal. Requires Python 3.9 or later.
3. On first launch, create and confirm a password for username **student**, then username **staff**. Use eight or more characters for each. The terminal hides password input. Use fictional demo credentials. Keep this terminal open.
4. The launcher opens http://127.0.0.1:7357 and the API on port 8092. Sign in as **student**. To use both accounts at once, open the same URL in another window and sign in as **staff**. Each tab uses its own session. Refresh the relevant queue after another user makes a change.

## Demonstrate both document paths
- As student, choose a document from the dropdown (including Certificate of Grades/COG, Transcript of Records/TOR, or Other), describe what you need in the text box, and submit. Staff refreshes the request queue to see the same description and can select **Verify request**, **Start processing**, then **Release document**. The student refreshes **Track my requests** to see the current status and progress, then selects **Acknowledge receipt**. Expand **Request history** to see who performed each step and when.
- For a Certified Copy, enter a fictional payment reference such as DEMO-1234. After verification, staff checks the displayed reference, selects **Approve reference**, then processes and releases the request.
- At Submitted or Payment review, staff can choose **Return for correction** and enter a reason. The student refreshes, selects **Edit correction**, updates the document, description, or reference and selects **Resubmit correction**. Staff verifies the same request number again.
- The worker delivers inbox notifications every two seconds. It alerts staff after 24 hours in an active state, escalates at 48 hours, and issues a daily Philippine-time pending summary. Staff also handles manual delivery failures. Click Refresh to view newly delivered messages.

## Database and earlier records
SQLite stores account salts and password hashes, requests, action history, notification jobs, inbox messages, audit logs and expiring sessions in backend/tracker.sqlite. Signing out revokes that session. New folders start with a fresh database. To carry earlier controlled records forward, stop both versions, back up the original database and **copy** it into this release's backend folder before first launch. The setup preserves prior request IDs, assigns Student A to student, and offers a student_b password if Student B owns old requests. Earlier staff notifications become visible to the merged staff role. History starts with actions performed in this release.

## Edit Flutter source
With Flutter 3.24.5 / Dart 3.5.4 and Chrome installed, close the preview launcher, start the API with **py -3 backend/server.py**, and in another terminal run **flutter pub get** then **flutter run -d chrome --web-port 7357**. A VS Code launch configuration is included. The compiled preview is supplied for immediate local use.

## Week 13 evidence
Run **py -3 backend/verify.py**. It uses a fresh temporary database and ephemeral accounts, independent of your saved work. Compare evidence/rerun with evidence/reference. The browser captures use a local Linux Chromium session. Capture your own Windows run and enter your own contribution and repository evidence. See docs/Week13_Portfolio.docx for the assigned schedule, flow, API and test references.

The two account roles implement the requested combined staff authority. The module identifies records personnel and approving staff separately. Confirm that one staff login may perform both duties for your graded demonstration. This application binds to loopback for controlled classroom use.

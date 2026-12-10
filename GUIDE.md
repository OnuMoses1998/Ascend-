# Ascend Platform v3: Start-to-Launch Guide

## What is new in v3
- **Cohorts with durations (admin):** each cohort has a start date, and each track inside it has its own length in weeks. Students can submit from the start date until the track's end plus the extra days you allow.
- **Bug fixed:** the old build could only hold one pending submission at a time. That is gone.
- Certificates can be **revoked, restored, featured and unfeatured**. A revoked certificate shows as REVOKED on the verify page.
- One submission per student per track (a "Needs Revision" one is replaced when they resubmit). Each submission gets a **README code** the student puts in their project README to prove it is theirs.
- Rate limits no longer count page loads, so students on one network do not block each other.
- Admin can reset a student or tutor password and delete job posts. Chat is **off** by default.
- `.gitignore` added so your passwords never reach GitHub. The example password is now rejected.

## Step 1. Create the free database (MongoDB Atlas)
1. Sign up at mongodb.com/atlas and create a **free (M0)** cluster. Check the current free limits.
2. **Database Access:** add a user with a password. Use letters and numbers only, to avoid encoding problems.
3. **Network Access:** add `0.0.0.0/0`. Hosts like Render change IP addresses, so you cannot pin one.
4. **Connect > Drivers:** copy the connection string. Put `/ascend` right after `.mongodb.net`, before the `?`:
   `mongodb+srv://USER:PASSWORD@cluster0.xxxxx.mongodb.net/ascend?retryWrites=true&w=majority`

## Step 2. Run it on your phone (Termux)
```
pkg update && pkg install nodejs git unzip
termux-setup-storage
cd ~
unzip ~/storage/downloads/ascend-platform-v3.zip
cd ascend-platform-v3
npm install
cp .env.example .env
nano .env
```
Fill in `MONGODB_URI`, `ADMIN_EMAIL` (your real email) and `ADMIN_PASSWORD` (12+ characters, new and private). Save with CTRL+X, then Y, then Enter. Start it with `npm start` and open http://localhost:3000.

## Step 3. Set up Cohort 1 (as admin)
1. Open **Staff / Lead Portal** and sign in with your `ADMIN_EMAIL` and `ADMIN_PASSWORD`.
2. Under **Cohorts & Track Durations** you will see "Cohort 1", started today with every track at 4 weeks.
3. Set the real **start date**, tick the tracks you are running, and type each track's **weeks**. Different tracks can have different lengths.
4. Set **extra days to submit** (7 is a good default), keep **Open to students** ticked, and press **Save changes**.
5. To run another intake later, use **New cohort**. To close one, untick **Open to students**.
6. Invite a Track Lead per track with **Invite a Track Lead**. Send them the token privately. They activate it under "Activate Tutor Invite".

## Step 4. Test it like a student
1. Register a student account. Pick your cohort and track, then submit with a real https link.
2. Copy the **README code** shown and check that the submission list also shows it.
3. As admin, open the review queue. Try **Request Revision**, resubmit as the student, then **Approve & Feature**.
4. Verify the certificate on the home page, then **Revoke** it and verify again. It should show REVOKED.

## Step 5. Put it on GitHub
```
git init
git add .
git commit -m "Ascend v3"
git branch -M main
git remote add origin https://github.com/OnuMoses1998/Ascend-Academy.git
git push -u origin main
```
Use a GitHub personal access token as the password. Run `git status` first and make sure `.env` is not listed.

## Step 6. Deploy (Render or Railway)
1. Create a **Web Service** from your GitHub repo. Build command `npm install`, start command `npm start`.
2. Add environment variables: `MONGODB_URI`, `ADMIN_EMAIL`, `ADMIN_PASSWORD`. Leave `CHAT_ENABLED` off.
3. Open your URL, check the Staff portal login, and confirm the cohort you made still shows. Your data lives in Atlas, so redeploys do not delete it.
4. Free web services may sleep when idle, so the first visit can be slow. A paid plan removes that. Check current prices.

## Step 7. Before real students join
- [ ] Review every page on your phone, including the admin tools.
- [ ] Add a short Terms and Privacy page (you store names and emails). Have it checked.
- [ ] Write your pass standard: working link, README code present, reviewer ran it, honest summary. Reply within a fixed time, such as 3 days.
- [ ] Add a free uptime check (such as UptimeRobot) on your site URL.
- [ ] Set up a WhatsApp or Telegram group for each cohort instead of the built-in chat.
- [ ] Only post jobs you checked yourself, and delete any that look like scams.

## Step 8. Run Cohort 1 (20 to 30 people)
- Review submissions every few days. Open the project, find the README code, run it, then approve or request changes with a clear reason.
- Feature only strong work. Revoke anything copied.
- When the cohort ends, untick **Open to students**, then create Cohort 2 with new dates and durations.

## Step 9. Later, when students are paying
Email verification, forgot-password by email, payments, live classes, track editing in the admin page, and anchoring each certificate hash on Base for stronger proof.

## Known limits
- Tracks (the four capstone briefs) are still written in `server.js`. Durations are admin-set, but adding or renaming a track needs a code edit.
- Student names are not verified. The README code and your review are the proof.
- Passwords can only be reset by you. Do not send temporary passwords over public channels.
- Logins end when the server restarts. Your admin password is re-applied from `.env` at each start.
- A revoked student cannot resubmit that track until you restore or handle it yourself.
- The page still uses inline scripts, so the security policy allows `unsafe-inline`. Escaping protects you today; moving scripts to files is the next hardening step.

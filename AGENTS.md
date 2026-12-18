# Canary repository instructions

Read the root [STATUS.md](STATUS.md) first when starting repository work. After a significant change, update the existing project status page before finishing. This includes features, refactors, multi-file fixes, dependency changes, and schema changes.

Keep the page self-contained in HTML with inline CSS and JavaScript. Include the project, last-updated date and time with timezone, branch, reviewed commit, 3–6 changes with file paths, decisions and open recommendations, verified and unverified claims, risks, priority-ordered next steps, and a dated history of the last ten entries. Base facts on Git changes, code, or test output. Exclude secrets, tokens, and internal hostnames.

Keep the target in STATUS.md and update its timestamp. If a suitable artifact publisher is available, update the existing artifact and keep its URL. Otherwise, update docs/status/index.html and commit it with the change. When the status page is itself part of a commit, use the reviewed source commit in its header. Report the page path and any verified GitHub Pages URL. Finish with one line of summary and the link.

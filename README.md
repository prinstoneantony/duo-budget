# Duo budget

A two-person monthly budget tracker. Static page on GitHub Pages; data lives as JSON in private repos:
one per person (`-p1`, `-p2`) and a `-shared` one holding monthly totals only.
Each device logs in with a fine-grained token for its own repo and the shared one (Contents: read and write).

# Tool-routing benchmark

60 tasks against 10, 100 and 300 installed apps (the 8 shipped packs plus synthetic competitors).
No model is called. A task carries the search phrase a model would send to `osi_find`, and a test
checks that the phrase only uses words from the user's prompt.

```sh
cargo test -p osi-eval-routing -- --nocapture    # with the score table
```

The release gate is 95 % for the right app and tool in first place, at every size. Only the 20 clear
requests are gated. The table also prints the other classes.

| Right app and tool first, 2026-12-23 | 10 apps | 100 apps | 300 apps |
|---|---:|---:|---:|
| First run, substring search | 80 % | 60 % | 60 % |
| Word search with ranking per tool | 100 % | 100 % | 95 % |

At 300 apps that is 19 of 20, so there is no margin. The search was rewritten while these tasks were
readable, so they are no longer a blind test. A second, private set of 20 requests scored 95 % at all
three sizes. It is not stored here, so that figure cannot be reproduced from this folder.

Known weak spot: for vague requests such as "quantify this gel", all fitting shipped apps reach the
top five in 10 of 12 cases with 10 or 100 apps, and in 6 of 12 with 300. Multi-step requests find the
right app for every step in 10, 8 and 7 of 10 cases.

Do not edit prompts, phrases or labels to raise a score. One task is 5 points, so a single run
cannot separate 90 % from 95 % with confidence. Some competitors truly overlap with a shipped
studio, such as a blot app for a blot task.

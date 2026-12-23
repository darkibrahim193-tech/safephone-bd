# Responsive Layout Rules

Breakpoints (tokens): phone 480, tablet 720, desktop 1024, wide 1440.
Content max-width 1080px, fluid padding, safe-area insets applied.
Tool grid: repeat(auto-fill, minmax(min(100%,230px),1fr)) — one column
on phones, never a scaled-down desktop.

Verified with headless Chromium (test-responsive + Phase 38 audit):
no horizontal overflow at 360/390/768/1024/1440 and 844x390 landscape;
tables and code blocks scroll inside .table-wrap/.code-viewer;
touch targets >= 44px (measured: 0 small targets at 390px after the
footer-link fix); header stays one row on phones (tagline hidden
<=480px). Android: Compose layouts use Space tokens and 44dp minimum
touch targets; small/standard/tablet via Material 3 window classes is
future work — visual verification pending MD's phone test.

## Premium breakpoints

Sidebar shell from 1024px (collapsible to 76px icon rail), dashboard
summary grid from 1280px, drawer + bottom navigation below 1024px,
global search wraps to its own row below 640px, brand wordmark hides
below 360px. Verified at 320-1920px with no horizontal overflow.

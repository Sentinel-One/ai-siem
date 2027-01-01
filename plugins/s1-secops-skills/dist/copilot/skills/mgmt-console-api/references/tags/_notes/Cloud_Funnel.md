<!-- tag: end -->

## Notes

- **Scope.** Pass `accountId` or `siteId` on the Cloud Funnel GETs. Without one they return 403
  (code 4030010), even on a token that sees a single account.
- **`GET /cloud-funnel/onboarding`** returns `bucketUrl`, `cloudProvider`, `desiredFields`,
  `disableStream`, `globalOnboardingExists`, `isInheriting` and `query`.
- **EDR Slim Schema.** A relational export schema with a smaller per-event payload and no data loss.
  You choose it on the console Cloud Funnel page. When it is on, the field selection is fixed. Google
  SecOps destinations require it; other providers can use it. The onboarding GET carries no schema
  field, so confirm the choice in the console.

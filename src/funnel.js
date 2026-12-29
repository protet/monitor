const SITE = "https://protet.io";

const link = (path, medium) => `${SITE}${path}?utm_source=github-action&utm_medium=${medium}`;

const footer = (medium) =>
  "This Action checks this one job. Protet for GitLab watches the jobs on your self-hosted GitLab runners, " +
  "in your own cluster and with no `.gitlab-ci.yml` changes, and sends its findings to your SIEM: " +
  `[protet.io/gitlab](${link("/gitlab", medium)})`;

const MALICIOUS_NOTE =
  "With Protet on your GitLab runners, the finding for a flagged job like this one also names the pod, namespace and node it ran on.";

const noTokenHelp = (medium) =>
  "**To get a verdict, add a Protet token.** " +
  `Create a free account at [protet.io/signup](${link("/signup", medium)}) ` +
  "(the free plan allows 100 build sessions a month, no card required), create a token in the dashboard " +
  "and store it as the repository secret `PROTET_TOKEN`. " +
  "Pull requests from forks get no secrets, so they read unverified.";

const bannerLine = () => `  Protet for GitLab runners: ${link("/gitlab", "log")}`;
const noTokenLogLine = () => `Create a token at ${link("/signup", "log")} and store it as the repository secret PROTET_TOKEN.`;

module.exports = { link, footer, MALICIOUS_NOTE, noTokenHelp, bannerLine, noTokenLogLine };

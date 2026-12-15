import {describe, expect, it} from "vitest";

import {accessAdmissionPolicy} from "../src/access-browser-login.js";

const access = {
  ARTIFACT_SERVER_CF_ACCESS_AUDIENCES: "app-audience,content-audience",
  ARTIFACT_SERVER_CF_ACCESS_LOGIN: "true",
  ARTIFACT_SERVER_CF_ACCESS_TEAM_DOMAIN: "https://example-team.cloudflareaccess.com/",
};

describe("Access auto-admission policy", () => {
  it("is off unless explicitly enabled", () => {
    expect(accessAdmissionPolicy(access)).toBeNull();
    expect(accessAdmissionPolicy({...access, ARTIFACT_SERVER_AUTO_ADMIT_OIDC_MEMBERS: "false"})).toBeNull();
  });

  it("maps the fork flag onto the Access provider with no domain restriction", () => {
    expect(accessAdmissionPolicy({...access, ARTIFACT_SERVER_AUTO_ADMIT_OIDC_MEMBERS: "true"})).toEqual({
      allowedEmailDomains: [],
      provider: "cloudflare-access:https://example-team.cloudflareaccess.com",
    });
  });

  it("refuses the flag without Access login and rejects ambiguous values", () => {
    expect(() => accessAdmissionPolicy({ARTIFACT_SERVER_AUTO_ADMIT_OIDC_MEMBERS: "true"}))
      .toThrow("use ARTIFACT_SERVER_OIDC_AUTO_ADMIT for OIDC");
    expect(() => accessAdmissionPolicy({
      ...access,
      ARTIFACT_SERVER_AUTO_ADMIT_OIDC_MEMBERS: "true",
      ARTIFACT_SERVER_CF_ACCESS_LOGIN: "false",
    })).toThrow("requires Access login");
    expect(() => accessAdmissionPolicy({...access, ARTIFACT_SERVER_AUTO_ADMIT_OIDC_MEMBERS: "yes"}))
      .toThrow("exactly true or false");
  });
});

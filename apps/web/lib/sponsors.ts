/**
 * Static, tracker-free sponsor configuration. Edit this file to sell a slot:
 * drop a square logo into /public/sponsors/ and add an entry below. Links get rel="sponsored".
 */
export interface Sponsor {
  name: string;
  tagline: string;
  href: string;
  /** Path under /public, e.g. "/sponsors/acme.png" (square, ≥ 80×80). Falls back to the initial. */
  logo?: string;
}

/** Single "Powered by" slot shown above the sponsor grid on the home page. */
export const POWERED_BY: Sponsor | null = null;

/** Home-page sponsor grid. An open "Your brand here" card is always appended. */
export const SPONSORS: Sponsor[] = [];

/** Audience line shown on the open slot card. */
export const SPONSOR_REACH = "Reach AppSec, DevSecOps & AI engineers";

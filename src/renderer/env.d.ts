import { AnonSurfApi } from "../shared/api";

declare global {
  interface Window {
    anonsurf: AnonSurfApi;
  }
}

export {};

import { ActivePorts } from "../../shared/types";

export interface ProxySnapshot {
  proxyEnable: number;
  proxyServer: string | null;
  proxyOverride: string | null;
  autoConfigUrl: string | null;
}

export interface SystemProxyAdapter {
  snapshotCurrent(): Promise<ProxySnapshot>;
  applyTorProxy(ports: ActivePorts, bypassList: string): Promise<void>;
  restoreSnapshot(snapshot: ProxySnapshot): Promise<void>;
  emergencyReset(): Promise<void>;
}

export class DryRunProxyAdapter implements SystemProxyAdapter {
  private activeSnapshot: ProxySnapshot = {
    proxyEnable: 0,
    proxyServer: null,
    proxyOverride: null,
    autoConfigUrl: null,
  };

  async snapshotCurrent(): Promise<ProxySnapshot> {
    return { ...this.activeSnapshot };
  }

  async applyTorProxy(ports: ActivePorts, bypassList: string): Promise<void> {
    this.activeSnapshot = {
      proxyEnable: 1,
      proxyServer: `http=127.0.0.1:${ports.http};https=127.0.0.1:${ports.http};socks=127.0.0.1:${ports.socks}`,
      proxyOverride: bypassList,
      autoConfigUrl: null,
    };
  }

  async restoreSnapshot(snapshot: ProxySnapshot): Promise<void> {
    this.activeSnapshot = { ...snapshot };
  }

  async emergencyReset(): Promise<void> {
    this.activeSnapshot = {
      proxyEnable: 0,
      proxyServer: null,
      proxyOverride: null,
      autoConfigUrl: null,
    };
  }
}

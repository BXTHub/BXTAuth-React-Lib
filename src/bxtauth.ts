import { Buffer } from "buffer";

interface BXTAuthOptions {
  name: string;
  ownerid: string;
  url?: string;
}

interface BXTAuthUserData {
  username: string;
  ip: string;
  hwid: string;
  expires: number;
  createdate: number;
  lastlogin: number;
  subscription: string;
  subscriptions: string;
}

interface BXTAuthAppData {
  numUsers: number;
  numKeys: number;
  app_ver: string;
  customer_panel: string;
  onlineUsers: number;
}

export default class BXTAuth {
  private name: string;
  private ownerid: string;
  private url: string = "https://bxthub.com/bxt-auth/api/1.2/";
  // Cloudflare DNS (1.1.1.1 / 1.0.0.1) DoH probe helper for browser diagnostics
  public static readonly CLOUDFLARE_DNS = ["1.1.1.1", "1.0.0.1"];
  private loggingEnabled: boolean = true;

  private sessionid?: string;
  private initialized: boolean = false;
  
  public user_data: BXTAuthUserData | null = null;
  public app_data: BXTAuthAppData | null = null;

  constructor(options: BXTAuthOptions) {
    this.name = options.name;
    this.ownerid = options.ownerid;
    this.url = options.url ?? "https://bxthub.com/bxt-auth/api/1.2/";

    if (!this.name || !this.ownerid) {
      throw new Error("Name and ownerid are required");
    }
  }

  async get_hwid(): Promise<string> {
    // 1. Desktop / Node / Electron runtime: fetch real Windows SID or Linux machine-id
    if (typeof process !== "undefined" && (process as any).versions?.node) {
      try {
        const cpMod = "child_process";
        const { execSync } = await import(/* @vite-ignore */ cpMod);
        if ((process as any).platform === "win32") {
          try {
            const out = execSync("wmic useraccount where name='%username%' get sid /value", { encoding: "utf8" });
            const m = out.match(/SID=([^\r\n\s]+)/i);
            if (m && m[1]) return m[1].trim();
          } catch {}
          const ps = execSync('powershell -NoProfile -Command "[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value"', { encoding: "utf8" }).trim();
          if (ps) return ps;
        } else {
          const fsMod = "fs";
          const fs = await import(/* @vite-ignore */ fsMod);
          if (fs.existsSync("/etc/machine-id")) {
            return fs.readFileSync("/etc/machine-id", "utf8").trim();
          }
        }
      } catch {}
    }

    // 2. Browser runtime: stable device fingerprint persisted in localStorage
    try {
      if (typeof localStorage !== "undefined") {
        const stored = localStorage.getItem("bxtauth_hwid");
        if (stored) return stored;
      }
      let canvasData = "";
      if (typeof document !== "undefined") {
        const canvas = document.createElement("canvas");
        const ctx = canvas.getContext("2d");
        if (ctx) {
          ctx.textBaseline = "top";
          ctx.font = "14px Arial";
          ctx.fillText("BXTAuth-HWID", 2, 2);
          canvasData = canvas.toDataURL();
        }
      }
      const fp = [
        typeof navigator !== "undefined" ? navigator.userAgent : "",
        typeof navigator !== "undefined" ? navigator.language : "",
        typeof navigator !== "undefined" ? String(navigator.hardwareConcurrency || "") : "",
        typeof screen !== "undefined" ? `${screen.width}x${screen.height}x${screen.colorDepth}` : "",
        String(new Date().getTimezoneOffset()),
        canvasData,
      ].join("|");
      let hash = 0;
      for (let i = 0; i < fp.length; i++) {
        hash = ((hash << 5) - hash) + fp.charCodeAt(i);
        hash |= 0;
      }
      const hwid = "WEB-" + Math.abs(hash).toString(16).toUpperCase().padStart(8, "0");
      if (typeof localStorage !== "undefined") {
        localStorage.setItem("bxtauth_hwid", hwid);
      }
      return hwid;
    } catch {
      return "WEB-UNKNOWN";
    }
  }

  async init() {
    if (this.sessionid && this.initialized) {
      return { success: true, message: "Application already initialized" };
    }

    let token: string = "";

    const post_data = {
      "type": "init",
      "name": this.name,
      "ownerid": this.ownerid,
    };

    const response = await this.__do_request(post_data) as any;

    if (response === "BXTAuth_Invalid") {
      throw new Error("This application does not exist");
    }

    if (response["success"] === false) {
      throw new Error(response["message"]);
    }

    this.sessionid = response["sessionid"];
    this.initialized = true;
    return { success: true, message: "Application initialized successfully" };
  }

  async register(username: string, password: string, license: string, hwid?: string) {
    this.checkinit();
    const resolvedHwid = hwid || await this.get_hwid();
    
    const post_data = {
      "type": "register",
      "name": this.name,
      "ownerid": this.ownerid,
      "sessionid": this.sessionid,
      "username": username,
      "pass": password,
      "key": license,
      "hwid": resolvedHwid,
    };

    const response = await this.__do_request(post_data) as any;

    if (response["success"] === true) {
      this.__load_user_data(response["info"]);
      return { success: true, message: response["message"], user_data: this.user_data };
    } else {
      return { success: false, message: response["message"] };
    }
  }

  async upgrade(username: string, license: string) {
    this.checkinit();
    
    const post_data = {
      "type": "upgrade",
      "name": this.name,
      "ownerid": this.ownerid,
      "sessionid": this.sessionid,
      "username": username,
      "key": license,
    };

    const response = await this.__do_request(post_data) as any;

    if (response["success"] === true) {
      return { success: true, message: response["message"] + " Restart the application to apply the changes." };
    } else {
      return { success: false, message: response["message"] };
    }
  }

  async login(username: string, password: string, code?: string, hwid?: string) {
    this.checkinit();
    const resolvedHwid = hwid || await this.get_hwid();
    
    const post_data = {
      "type": "login",
      "name": this.name,
      "ownerid": this.ownerid,
      "sessionid": this.sessionid,
      "username": username,
      "pass": password,
      "hwid": resolvedHwid,

      ...code && { "code": code },
    };

    const response = await this.__do_request(post_data) as any;

    if (response["success"] === true) {
      this.__load_user_data(response["info"]);
      return { success: true, message: response["message"], user_data: this.user_data };
    } else {
      return { success: false, message: response["message"] };
    }
  }

  async license(license: string, code?: string, hwid?: string) {
    this.checkinit();
    const resolvedHwid = hwid || await this.get_hwid();
    
    const post_data = {
      "type": "license",
      "name": this.name,
      "ownerid": this.ownerid,
      "sessionid": this.sessionid,
      "key": license,
      "hwid": resolvedHwid,

      ...code && { "code": code },
    };

    const response = await this.__do_request(post_data) as any;

    if (response["success"] === true) {
      this.__load_user_data(response["info"]);
      return { success: true, message: response["message"], user_data: this.user_data };
    } else {
      return { success: false, message: response["message"] };
    }
  }

  async var(name: string) {
    this.checkinit();
    
    const post_data = {
      "type": "var",
      "name": this.name,
      "ownerid": this.ownerid,
      "sessionid": this.sessionid,
      "varid": name
    };

    const response = await this.__do_request(post_data) as any;

    if (response["success"] === true) {
      return response["message"];
    } else {
      throw new Error(response["message"]);
    }
  }

  async getvar(name: string) {
    this.checkinit();
    
    const post_data = {
      "type": "getvar",
      "name": this.name,
      "ownerid": this.ownerid,
      "sessionid": this.sessionid,
      "var": name
    };

    const response = await this.__do_request(post_data) as any;

    if (response["success"] === true) {
      return response["response"];
    } else {
      return null;
    }
  }

  async setvar(name: string, value: string) {
    this.checkinit();
    
    const post_data = {
      "type": "setvar",
      "name": this.name,
      "ownerid": this.ownerid,
      "sessionid": this.sessionid,
      "var": name,
      "data": value,
    };

    const response = await this.__do_request(post_data) as any;
    console.log(post_data)
    console.log(response)

    if (response["success"] === true) {
      return true;
    } else {
      throw new Error(response["message"]);
    }
  }

  async ban() {
    this.checkinit();
    
    const post_data = {
      "type": "ban",
      "name": this.name,
      "ownerid": this.ownerid,
      "sessionid": this.sessionid,
    };

    const response = await this.__do_request(post_data) as any;

    if (response["success"] === true) {
      return true;
    } else {
      throw new Error(response["message"]);
    }
  }

  async file(id: string) {
    this.checkinit();
    
    const post_data = {
      "type": "file",
      "name": this.name,
      "ownerid": this.ownerid,
      "sessionid": this.sessionid,
      "fileid": id
    };

    const response = await this.__do_request(post_data) as any;

    if (response["success"] === true) {
      return Buffer.from(response["contents"], "hex");
    } else {
      throw new Error(response["message"]);
    }
  }

  async webhook(id: string, param: string, body?: string, conttype?: string) {
    this.checkinit();
    
    const post_data = {
      "type": "webhook",
      "name": this.name,
      "ownerid": this.ownerid,
      "sessionid": this.sessionid,
      "webid": id,
      "params": param,
      "body": body,
      "conttype": conttype,
    };

    const response = await this.__do_request(post_data) as any;

    if (response["success"] === true) {
      return response["message"];
    } else {
      throw new Error(response["message"]);
    }
  }

  async check() {
    this.checkinit();
    
    const post_data = {
      "type": "check",
      "name": this.name,
      "ownerid": this.ownerid,
      "sessionid": this.sessionid,
    };

    const response = await this.__do_request(post_data) as any;

    if (response["success"] === true) {
      return true;
    } else {
      return false;
    }
  }

  async checkblacklist() {
    this.checkinit();
    
    const post_data = {
      "type": "checkblacklist",
      "name": this.name,
      "ownerid": this.ownerid,
      "sessionid": this.sessionid,
    };

    const response = await this.__do_request(post_data) as any;

    if (response["success"] === true) {
      return true;
    } else {
      return false;
    }
  }

  async log(message: string) {
    this.checkinit();
    
    const post_data = {
      "type": "log",
      "name": this.name,
      "ownerid": this.ownerid,
      "sessionid": this.sessionid,
      "message": message,
      "pcuser": "WebUser", // Browser environment doesn't have os.userInfo()
    };

    await this.__do_request(post_data) as any;
  }

  async fetchOnline() {
    this.checkinit();
    
    const post_data = {
      "type": "fetchOnline",
      "name": this.name,
      "ownerid": this.ownerid,
      "sessionid": this.sessionid,
    };

    const response = await this.__do_request(post_data) as any;

    if (response["success"] === true) {
      if (Number(response["users"]) === 0) {
        return null;
      } else {
        return Number(response["users"]);
      }
    } else {
      return false;
    }
  }

  async fetchStats() {
    this.checkinit();
    
    const post_data = {
      "type": "fetchStats",
      "name": this.name,
      "ownerid": this.ownerid,
      "sessionid": this.sessionid,
    };

    const response = await this.__do_request(post_data) as any;

    if (response["success"] === true) {
      this.__load_app_data(response["appinfo"]);
    }
  }

  async chatGet(channel: string) {
    this.checkinit();
    
    const post_data = {
      "type": "chatget",
      "name": this.name,
      "ownerid": this.ownerid,
      "sessionid": this.sessionid,
      "channel": channel,
    };

    const response = await this.__do_request(post_data) as any;

    if (response["success"] === true) {
      return response["messages"];
    } else {
      return false;
    }
  }

  async chatSend(message: string, channel: string) {
    this.checkinit();
    
    const post_data = {
      "type": "chatsend",
      "name": this.name,
      "ownerid": this.ownerid,
      "sessionid": this.sessionid,
      "channel": channel,
      "message": message,
    };

    const response = await this.__do_request(post_data) as any;

    if (response["success"] === true) {
      return true;
    } else {
      return false;
    }
  }

  async changeUsername(username: string) {
    this.checkinit();
    
    const post_data = {
      "type": "changeUsername",
      "newUsername": username,
      "name": this.name,
      "ownerid": this.ownerid,
      "sessionid": this.sessionid,
    };

    const response = await this.__do_request(post_data) as any;

    if (response["success"] === true) {
      return { success: true, message: "Username changed successfully" };
    } else {
      return { success: false, message: response["message"] || "Failed to change username" };
    }
  }

  async logout() {
    this.checkinit();
    
    const post_data = {
      "type": "logout",
      "name": this.name,
      "ownerid": this.ownerid,
      "sessionid": this.sessionid,
    };

    const response = await this.__do_request(post_data) as any;

    if (response["success"] === true) {
      this.sessionid = undefined;
      this.initialized = false;
      this.user_data = null;
      return { success: true, message: "Logged out successfully" };
    } else {
      throw new Error(response["message"]);
    }
  }

  async enable2FA(code?: string) {
    this.checkinit();

    const post_data = {
      "type": "2faenable",
      "name": this.name,
      "ownerid": this.ownerid,
      "sessionid": this.sessionid,
      ...code && { "code": code },
    };

    const response = await this.__do_request(post_data) as any;

    if (response["success"] === true) {
      return { 
        success: true, 
        message: response["message"],
        "2fa": response["2fa"] 
      };
    } else {
      return { success: false, message: response["message"] };
    }
  }

  async disable2FA(code: string) {
    this.checkinit();
    
    const post_data = {
      "type": "2fadisable",
      "name": this.name,
      "ownerid": this.ownerid,
      "sessionid": this.sessionid,
      "code": code,
    };

    const response = await this.__do_request(post_data) as any;

    return { success: response["success"], message: response["message"] };
  }

  async checkinit() {
    if (!this.sessionid && !this.initialized) {
      throw new Error("Application not initialized");
    }
  }

  private async __do_request(data: any) {
    try {
      const response = await fetch(this.url, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
        },
        // @ts-ignore - Why does it error? No fucking clue but it works
        body: new URLSearchParams(data).toString(),
      });

      if (!response.ok) {
        throw new Error(`HTTP error! Status: ${response.status}`);
      }

      const rawText = await response.text();
      if (rawText === "BXTAuth_Invalid") {
        return rawText;
      }
      if (!rawText || !rawText.trim()) {
        return { success: true };
      }
      const responseData = JSON.parse(rawText);
      const dontRunExtra = ["log", "file", "2faenable", "2fadisable"];
      if (dontRunExtra.includes(data.type)) {
        return responseData;
      }

      return responseData;
    } catch (error) {
      if (error instanceof Error) {
        throw error;
      }
      throw new Error(`Unexpected error: ${error}`);
    }
  }

  private redactField(content: string, field: string): string {
    const regex = new RegExp(`"${field}":\\s*".*?"`, "g");
    return content.replace(regex, `"${field}": "[REDACTED]"`);
  }

  private __load_app_data(data: any) {
    this.app_data = {
      numUsers: data["numUsers"],
      numKeys: data["numKeys"],
      app_ver: data["version"],
      customer_panel: data["customerPanelLink"],
      onlineUsers: data["numOnlineUsers"],
    }
  }

  private __load_user_data(data: any) {
    this.user_data = {
      username: data["username"],
      ip: data["ip"],
      hwid: data["hwid"] || "N/A",
      expires: data["subscriptions"][0]["expiry"],
      createdate: data["createdate"],
      lastlogin: data["lastlogin"],
      subscription: data["subscriptions"][0]["subscription"],
      subscriptions: data["subscriptions"],
    }
  }
}

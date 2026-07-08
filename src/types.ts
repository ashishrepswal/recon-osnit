export interface User {
  id: string;
  username: string;
  createdAt: string;
}

export interface AuthState {
  user: User | null;
  token: string | null;
  loading: boolean;
  error: string | null;
}

export interface ScanResult {
  id: string;
  target: string;
  type: 'email' | 'domain';
  timestamp: string;
  securityScore: number;
  emailValidation?: {
    isValid: boolean;
    hasMx: boolean;
    isDisposable: boolean;
    domain: string;
    details: string;
  };
  dnsInfo?: {
    a: string[];
    mx: Array<{ exchange: string; priority: number }>;
    txt: string[][];
    ns: string[];
    cname: string[];
  };
  whois?: {
    registrar?: string;
    creationDate?: string;
    expirationDate?: string;
    status?: string[];
    raw?: string;
  };
  geoip?: {
    ip: string;
    country: string;
    countryCode: string;
    region: string;
    city: string;
    lat: number;
    lon: number;
    org: string;
  };
  securityAnalysis?: {
    spf: { present: boolean; raw?: string; status: 'secure' | 'warning' | 'missing' };
    dkim: { present: boolean; status: 'secure' | 'warning' | 'missing' };
    dmarc: { present: boolean; raw?: string; status: 'secure' | 'warning' | 'missing' };
    sslCert?: {
      valid: boolean;
      issuer?: string;
      validTo?: string;
      protocol?: string;
      daysRemaining?: number;
    };
    httpHeaders?: Array<{ name: string; value: string; status: 'secure' | 'missing' | 'neutral' }>;
    riskScore: number;
    riskLevel: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
    findings: Array<{
      category: string;
      severity: 'low' | 'medium' | 'high' | 'critical';
      title: string;
      description: string;
      recommendation: string;
    }>;
    summary: string;
  };
}

export interface Stats {
  totalScans: number;
  totalDomains: number;
  avgSecurityScore: number;
  totalExports: number;
}

export interface LogEntry {
  timestamp: string;
  level: 'info' | 'warn' | 'success' | 'error';
  message: string;
}

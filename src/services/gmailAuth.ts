import { initializeApp, getApps, getApp } from 'firebase/app';
import {
  getAuth,
  GoogleAuthProvider,
  onAuthStateChanged,
  signInWithPopup,
  type User,
} from 'firebase/auth';
import firebaseConfig from '../../firebase-applet-config.json';

// Minimum least-privilege scope required to send rescue alert emails via Gmail.
export const GMAIL_SCOPES = ['https://www.googleapis.com/auth/gmail.send'];

const app = getApps().length > 0 ? getApp() : initializeApp(firebaseConfig);
const auth = getAuth(app);

const provider = new GoogleAuthProvider();
for (const scope of GMAIL_SCOPES) {
  provider.addScope(scope);
}
// Ensure the user can choose which Gmail account sends the rescue alert.
provider.setCustomParameters({ prompt: 'select_account' });

// Access token lives strictly in JS memory — never in localStorage or sessionStorage.
let cachedAccessToken: string | null = null;
let cachedUser: User | null = null;
let isSigningIn = false;

export interface GmailSession {
  user: User;
  accessToken: string;
}

export function initGmailAuth(
  onConnected: (session: GmailSession) => void,
  onDisconnected: () => void
): () => void {
  return onAuthStateChanged(auth, (user: User | null) => {
    if (user && cachedAccessToken) {
      cachedUser = user;
      onConnected({ user, accessToken: cachedAccessToken });
    } else if (!isSigningIn) {
      cachedAccessToken = null;
      cachedUser = null;
      onDisconnected();
    }
  });
}

function formatGmailAuthError(err: unknown): string {
  const code =
    typeof err === 'object' && err !== null && 'code' in err
      ? String((err as { code?: unknown }).code ?? '')
      : '';
  switch (code) {
    case 'auth/popup-blocked':
      return 'Your browser blocked the Google sign-in pop-up. Please allow pop-ups for this site and try again, or use "Open in Email App".';
    case 'auth/popup-closed-by-user':
    case 'auth/cancelled-popup-request':
      return 'Google sign-in was cancelled before finishing. Please try again or use "Open in Email App".';
    case 'auth/unauthorized-domain':
      return 'This preview domain is not yet allowed for Google sign-in. You can still send right away using "Open in Email App".';
    case 'auth/operation-not-allowed':
      return 'Google sign-in is not enabled yet for this project. You can send right away using "Open in Email App".';
    case 'auth/account-exists-with-different-credential':
      return 'An account already exists with a different sign-in method. Try another Google account or use "Open in Email App".';
    default:
      if (err instanceof Error && err.message) {
        return err.message;
      }
      return 'Could not connect Gmail. Please try again or use "Open in Email App".';
  }
}

export async function connectGmail(): Promise<GmailSession> {
  isSigningIn = true;
  try {
    const result = await signInWithPopup(auth, provider);
    const credential = GoogleAuthProvider.credentialFromResult(result);
    if (!credential?.accessToken) {
      throw new Error('Could not obtain Gmail permission token. Please try signing in again.');
    }
    cachedAccessToken = credential.accessToken;
    cachedUser = result.user;
    return { user: result.user, accessToken: cachedAccessToken };
  } catch (err) {
    throw new Error(formatGmailAuthError(err));
  } finally {
    isSigningIn = false;
  }
}

export function getGmailAccessToken(): string | null {
  return cachedAccessToken;
}

export function getConnectedGmailUser(): User | null {
  return cachedAccessToken ? cachedUser : null;
}

export function clearCachedGmailToken(): void {
  cachedAccessToken = null;
}

export async function disconnectGmail(): Promise<void> {
  cachedAccessToken = null;
  cachedUser = null;
  try {
    if (auth.currentUser) {
      await auth.signOut();
    }
  } catch {
    // Non-fatal if Firebase session is already cleared
  }
}

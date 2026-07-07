// background.js - Service Worker for MultiLogin (Manifest V3)

let tabProfiles = {};
let tabHistory = {};
let virtualCookies = {};
let tabRuleIds = {};
let activeTabId = null;
let currentWindowId = null;

let isLoaded = false;
let loadPromise = null;

// Initialize state from local storage
async function loadState() {
    return new Promise((resolve) => {
        chrome.storage.local.get(["tabProfiles", "tabHistory", "virtualCookies", "tabRuleIds"], (res) => {
            tabProfiles = res.tabProfiles || {};
            tabHistory = res.tabHistory || {};
            virtualCookies = res.virtualCookies || {};
            tabRuleIds = res.tabRuleIds || {};
            resolve();
        });
    });
}

// Persist state to local storage
async function saveState() {
    return new Promise((resolve) => {
        chrome.storage.local.set({
            tabProfiles,
            tabHistory,
            virtualCookies,
            tabRuleIds
        }, resolve);
    });
}

function ensureLoaded() {
    if (!loadPromise) {
        loadPromise = loadState().then(() => {
            isLoaded = true;
        });
    }
    return loadPromise;
}

// Parse Set-Cookie header
function parseSetCookie(headerValue, requestUrl) {
    const parts = headerValue.split(';');
    const pair = parts[0].trim().split('=');
    if (pair.length < 2) return null;
    const name = pair[0].trim();
    const value = pair.slice(1).join('=').trim();
    const cookie = { name, value };
    
    const urlObj = new URL(requestUrl);
    cookie.domain = urlObj.hostname;
    cookie.path = '/';
    
    for (let i = 1; i < parts.length; i++) {
        const part = parts[i].trim();
        const eqIdx = part.indexOf('=');
        let attrName, attrValue;
        if (eqIdx === -1) {
            attrName = part.toLowerCase();
            attrValue = true;
        } else {
            attrName = part.substring(0, eqIdx).trim().toLowerCase();
            attrValue = part.substring(eqIdx + 1).trim();
        }
        
        if (attrName === 'domain') {
            cookie.domain = attrValue.startsWith('.') ? attrValue.substring(1) : attrValue;
        } else if (attrName === 'path') {
            cookie.path = attrValue;
        } else if (attrName === 'secure') {
            cookie.secure = true;
        } else if (attrName === 'httponly') {
            cookie.httpOnly = true;
        } else if (attrName === 'expires') {
            cookie.expires = attrValue;
        }
    }
    return cookie;
}

// Get merged cookies for a specific domain matching the domain hierarchy
function getMergedCookies(profile, domain) {
    const profileCookies = virtualCookies[profile] || {};
    const merged = {};
    
    for (const cookieDomain of Object.keys(profileCookies)) {
        if (domain === cookieDomain || domain.endsWith("." + cookieDomain)) {
            const cookiesForDomain = profileCookies[cookieDomain];
            for (const [name, cookie] of Object.entries(cookiesForDomain)) {
                merged[name] = cookie.value;
            }
        }
    }
    
    return Object.entries(merged)
        .map(([name, val]) => `${name}=${val}`)
        .join("; ");
}

// Update declarativeNetRequest rules for a tab
async function updateRulesForTab(tabId) {
    const profile = tabProfiles[tabId];
    if (!profile) {
        console.log(`[MultiLogin] No profile found for tab ${tabId}, skipping rule updates.`);
        return;
    }
    
    const oldRuleIds = tabRuleIds[tabId] || [];
    const newRules = [];
    
    // Build a set of all currently active rule IDs (excluding old rules for this tab)
    const activeIds = new Set();
    for (const tid in tabRuleIds) {
        if (parseInt(tid, 10) !== tabId) {
            tabRuleIds[tid].forEach(id => activeIds.add(id));
        }
    }
    
    const getNextId = () => {
        let id = 1;
        while (activeIds.has(id)) {
            id++;
        }
        activeIds.add(id);
        return id;
    };
    
    // Explicitly define all resource types to ensure main_frame, sub_frame, and APIs are intercepted
    const ALL_RESOURCE_TYPES = [
        "main_frame",
        "sub_frame",
        "stylesheet",
        "script",
        "image",
        "font",
        "object",
        "xmlhttprequest",
        "ping",
        "csp_report",
        "media",
        "websocket",
        "other"
    ];
    
    // Rule to strip Set-Cookie response header for this tab
    newRules.push({
        id: getNextId(),
        priority: 1,
        condition: {
            tabIds: [tabId],
            resourceTypes: ALL_RESOURCE_TYPES
        },
        action: {
            type: "modifyHeaders",
            responseHeaders: [
                { header: "Set-Cookie", operation: "remove" }
            ]
        }
    });
    
    // Rule to strip default Cookie request header for this tab
    newRules.push({
        id: getNextId(),
        priority: 1,
        condition: {
            tabIds: [tabId],
            resourceTypes: ALL_RESOURCE_TYPES
        },
        action: {
            type: "modifyHeaders",
            requestHeaders: [
                { header: "Cookie", operation: "remove" }
            ]
        }
    });
    
    // Rules for each domain with custom cookies in this profile
    const profileCookies = virtualCookies[profile] || {};
    for (const domain of Object.keys(profileCookies)) {
        const cookieString = getMergedCookies(profile, domain);
        if (cookieString) {
            newRules.push({
                id: getNextId(),
                priority: 2 + domain.split('.').length,
                condition: {
                    tabIds: [tabId],
                    urlFilter: "||" + domain,
                    resourceTypes: ALL_RESOURCE_TYPES
                },
                action: {
                    type: "modifyHeaders",
                    requestHeaders: [
                        { header: "Cookie", operation: "set", value: cookieString }
                    ]
                }
            });
        }
    }
    
    tabRuleIds[tabId] = newRules.map(r => r.id);
    await saveState();
    
    console.log(`[MultiLogin] Updating DNR rules for tab ${tabId} (Profile: ${profile}). Removing rule IDs:`, oldRuleIds, "Adding rules:", newRules);
    
    return new Promise((resolve) => {
        chrome.declarativeNetRequest.updateSessionRules({
            removeRuleIds: oldRuleIds,
            addRules: newRules
        }, () => {
            if (chrome.runtime.lastError) {
                console.error("[MultiLogin] DNR rules update failed:", chrome.runtime.lastError);
            } else {
                console.log(`[MultiLogin] Successfully updated DNR rules for tab ${tabId}.`);
            }
            resolve();
        });
    });
}

const ruleUpdateQueue = {};

async function queueRuleUpdate(tabId) {
    if (!ruleUpdateQueue[tabId]) {
        ruleUpdateQueue[tabId] = Promise.resolve();
    }
    
    const nextUpdate = ruleUpdateQueue[tabId].then(async () => {
        try {
            await updateRulesForTab(tabId);
        } catch (err) {
            console.error(`[MultiLogin] Queued rule update failed for tab ${tabId}:`, err);
        }
    });
    
    ruleUpdateQueue[tabId] = nextUpdate;
    return nextUpdate;
}

// Set tab profile and update rules
async function setTabProfile(tabId, profile) {
    if (profile) {
        tabProfiles[tabId] = profile;
        await saveState();
        await queueRuleUpdate(tabId);
        updateBadge(tabId, profile);
    }
}

// Clean up tab state and rules
async function cleanTab(tabId) {
    const profile = tabProfiles[tabId];
    if (profile) {
        delete tabProfiles[tabId];
        delete tabHistory[tabId];
        
        const oldRuleIds = tabRuleIds[tabId] || [];
        delete tabRuleIds[tabId];
        
        if (oldRuleIds.length > 0) {
            chrome.declarativeNetRequest.updateSessionRules({
                removeRuleIds: oldRuleIds
            });
        }
        
        // Check if any other tab is still using this profile
        let otherTabUsesProfile = false;
        for (const otherTabId in tabProfiles) {
            if (tabProfiles[otherTabId] === profile) {
                otherTabUsesProfile = true;
                break;
            }
        }
        
        if (!otherTabUsesProfile) {
            delete virtualCookies[profile];
        }
        
        await saveState();
    }
}

// Update icon badge
function updateBadge(tabId, profile) {
    console.log(`[MultiLogin] updateBadge called for tab ${tabId} with profile ${profile}`);
    if (profile) {
        const text = profile.substring(0, profile.indexOf("_@@@_"));
        console.log(`[MultiLogin] Setting badge text "${text}" and color "#006600" for tab ${tabId}`);
        chrome.action.setBadgeBackgroundColor({
            color: "#006600",
            tabId: tabId
        }, () => {
            if (chrome.runtime.lastError) {
                console.error("[MultiLogin] Error setting badge color:", chrome.runtime.lastError);
            }
        });
        chrome.action.setBadgeText({
            text: text,
            tabId: tabId
        }, () => {
            if (chrome.runtime.lastError) {
                console.error("[MultiLogin] Error setting badge text:", chrome.runtime.lastError);
            }
        });
    } else {
        console.log(`[MultiLogin] Clearing badge for tab ${tabId}`);
        chrome.action.setBadgeText({
            text: "",
            tabId: tabId
        }, () => {
            if (chrome.runtime.lastError) {
                console.error("[MultiLogin] Error clearing badge text:", chrome.runtime.lastError);
            }
        });
    }
}

// Listen to Click on Action Icon
chrome.action.onClicked.addListener(async () => {
    await ensureLoaded();
    chrome.storage.sync.get("use", function (c) {
        let n = (c.use || 0) + 1;
        chrome.storage.sync.set({ use: n });
        chrome.tabs.create({}, async function (tab) {
            await setTabProfile(tab.id, tab.id + "_@@@_");
        });
    });
});

// Extension Initialization
chrome.runtime.onInstalled.addListener(async (details) => {
    await ensureLoaded();
    
    chrome.storage.sync.get("date", function (o) {
        if (!o.date) {
            chrome.storage.sync.set({ date: new Date().getTime() });
        }
    });
    chrome.storage.sync.get("use", function (c) {
        if (!c.use) {
            chrome.storage.sync.set({ use: 0 });
        }
    });
    chrome.storage.sync.get("uid", function (s) {
        if (!s.uid) {
            chrome.storage.sync.set({ uid: generateUid() });
        }
    });
    chrome.storage.local.get("mid", function (m) {
        if (!m.mid) {
            chrome.storage.local.set({ mid: generateUid() });
        }
    });
    chrome.storage.local.get("orgVersion", function (data) {
        if (!data.orgVersion) {
            chrome.storage.local.set({ orgVersion: chrome.runtime.getManifest().version });
        }
    });

    // Create Context Menus
    chrome.contextMenus.create({
        id: "duplicate_new_identity",
        title: "Duplicate Page in New Identity",
        contexts: ["page", "image"]
    });
    chrome.contextMenus.create({
        id: "open_link_new_identity",
        title: "Open Link in New Identity",
        contexts: ["link"]
    });
});

function generateUid() {
    return ("000000000000" + (Math.random() * Math.pow(36, 12)).toString(36)).substr(-12);
}

// Handle Context Menu Clicks
chrome.contextMenus.onClicked.addListener(async (info, tab) => {
    await ensureLoaded();
    let url = info.pageUrl;
    if (info.linkUrl) {
        url = info.linkUrl;
    }
    
    chrome.storage.sync.get("use", function (c) {
        let n = (c.use || 0) + 1;
        chrome.storage.sync.set({ use: n });
        chrome.tabs.create({ url: url }, async function (newTab) {
            await setTabProfile(newTab.id, newTab.id + "_@@@_");
        });
    });
});

// Tab Listeners
chrome.tabs.onCreated.addListener(async function (tab) {
    await ensureLoaded();
    if (tab && tab.id) {
        const tabId = tab.id;
        const url = tab.pendingUrl || tab.url || "";
        
        if (tab.openerTabId && !url.startsWith("chrome")) {
            const parentProfile = tabProfiles[tab.openerTabId];
            if (parentProfile) {
                await setTabProfile(tabId, parentProfile);
                tabHistory[tabId] = tab.openerTabId;
                return;
            }
        }
        
        if (!tab.openerTabId && currentWindowId && activeTabId && currentWindowId !== tab.windowId) {
            const activeProfile = tabProfiles[activeTabId];
            if (activeProfile) {
                await setTabProfile(tabId, activeProfile);
                tabHistory[tabId] = true;
                return;
            }
        }
        
        tabHistory[tabId] = true;
    }
});

chrome.tabs.onRemoved.addListener(async function (tabId) {
    await ensureLoaded();
    await cleanTab(tabId);
});

chrome.tabs.onReplaced.addListener(async function (addedTabId, removedTabId) {
    await ensureLoaded();
    const profile = tabProfiles[removedTabId];
    if (profile) {
        await setTabProfile(addedTabId, profile);
        await cleanTab(removedTabId);
    }
});

chrome.tabs.onUpdated.addListener(async function (tabId, changeInfo) {
    await ensureLoaded();
    if (changeInfo.status === "loading") {
        const profile = tabProfiles[tabId];
        if (profile) {
            updateBadge(tabId, profile);
        }
    }
});

// Window Listeners to track active contexts
chrome.windows.getCurrent({}, async (window) => {
    await ensureLoaded();
    if (window && window.type === "normal") {
        currentWindowId = window.id;
        chrome.tabs.query({ active: true, windowId: currentWindowId }, (results) => {
            if (results && results[0]) {
                activeTabId = results[0].id;
            }
        });
    }
});

chrome.windows.onFocusChanged.addListener(async (windowId) => {
    await ensureLoaded();
    if (windowId && windowId > -1) {
        chrome.windows.get(windowId, {}, (window) => {
            if (window && window.type === "normal") {
                currentWindowId = windowId;
                chrome.tabs.query({ active: true, windowId: currentWindowId }, (results) => {
                    if (results && results[0]) {
                        activeTabId = results[0].id;
                    }
                });
            }
        });
    }
});

// Active tab changed
chrome.tabs.onActivated.addListener(async (activeInfo) => {
    await ensureLoaded();
    currentWindowId = activeInfo.windowId;
    activeTabId = activeInfo.tabId;
});

// Intercept cookies from response headers
chrome.webRequest.onHeadersReceived.addListener(
    async function (details) {
        await ensureLoaded();
        const tabId = details.tabId;
        if (!tabId || tabId < 0) return;
        
        const profile = tabProfiles[tabId];
        if (!profile) return;
        
        const responseHeaders = details.responseHeaders || [];
        let cookiesChanged = false;
        
        for (const header of responseHeaders) {
            if (header.name.toLowerCase() === 'set-cookie') {
                const cookie = parseSetCookie(header.value, details.url);
                if (cookie) {
                    if (!virtualCookies[profile]) {
                        virtualCookies[profile] = {};
                    }
                    if (!virtualCookies[profile][cookie.domain]) {
                        virtualCookies[profile][cookie.domain] = {};
                    }
                    virtualCookies[profile][cookie.domain][cookie.name] = cookie;
                    cookiesChanged = true;
                }
            }
        }
        
        if (cookiesChanged) {
            console.log(`[MultiLogin] Cookies updated for tab ${tabId} (Profile: ${profile}). Virtual cookies now:`, virtualCookies[profile]);
            await saveState();
            await queueRuleUpdate(tabId);
            
            // Notify all content scripts in this tab about the new cookies
            const cookieString = getMergedCookies(profile, new URL(details.url).hostname);
            console.log(`[MultiLogin] Broadcasting updated cookieString to tab ${tabId}: "${cookieString}"`);
            chrome.tabs.sendMessage(tabId, {
                type: "cookies_updated",
                cookieString: cookieString
            }).catch(() => {}); // ignore errors if content script is not loaded yet
        }
    },
    { urls: ["http://*/*", "https://*/*"] },
    ["responseHeaders", "extraHeaders"]
);

// Listen to connections from Content Scripts
chrome.runtime.onConnect.addListener(function (port) {
    port.onMessage.addListener(async function (msg) {
        await ensureLoaded();
        if (msg.type === "3" || msg.type === 3) {
            if (port.sender.tab) {
                const tabId = port.sender.tab.id;
                const profile = tabProfiles[tabId];
                const hostname = port.sender.tab.url ? new URL(port.sender.tab.url).hostname : "";
                
                port.postMessage({
                    type: 4,
                    profile: profile || null,
                    cookieString: profile ? getMergedCookies(profile, hostname) : ""
                });
            }
        }
    });
});

// Handle custom messages from Content Scripts
chrome.runtime.onMessage.addListener(async (msg, sender, sendResponse) => {
    await ensureLoaded();
    const tabId = sender.tab ? sender.tab.id : null;
    if (!tabId) return;
    
    const profile = tabProfiles[tabId];
    if (!profile) return;
    
    if (msg.type === "set_cookie") {
        const url = sender.tab.url;
        const cookie = parseSetCookie(msg.cookie, url);
        if (cookie) {
            if (!virtualCookies[profile]) {
                virtualCookies[profile] = {};
            }
            if (!virtualCookies[profile][cookie.domain]) {
                virtualCookies[profile][cookie.domain] = {};
            }
            virtualCookies[profile][cookie.domain][cookie.name] = cookie;
            await saveState();
            await queueRuleUpdate(tabId);
            
            // Broadcast back to ensure other frames in the same tab get it
            chrome.tabs.sendMessage(tabId, {
                type: "cookies_updated",
                cookieString: getMergedCookies(profile, new URL(url).hostname)
            }).catch(() => {});
        }
    }
});

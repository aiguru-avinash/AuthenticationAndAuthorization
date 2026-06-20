/**
 * AUTHORIZATION MODELS
 * ----------------------
 * Authorization answers: "What can this user DO once they are in?"
 * Authentication (previous demos) answered: "Who is this user?"
 *
 * This module demonstrates all 3 major authorization models:
 *
 * ┌───────────────────────────────────────────────────────────────────────────┐
 * │ Model  │ Basis              │ Complexity │ Real Example                  │
 * ├────────┼────────────────────┼────────────┼───────────────────────────────┤
 * │ RBAC   │ Roles              │ Low        │ GitHub (admin/editor/viewer)   │
 * │ ABAC   │ Attributes/Policy  │ High       │ AWS IAM, enterprise systems    │
 * │ ACL    │ Per-resource list  │ Medium     │ Google Drive, file systems     │
 * └───────────────────────────────────────────────────────────────────────────┘
 *
 * ALL routes in this module use JWT for authentication first,
 * then apply the respective authorization model.
 *
 * TEST SETUP:
 * 1. Login to get a JWT:
 *    curl -X POST http://localhost:3000/jwt/login \
 *         -H "Content-Type: application/json" \
 *         -d '{"username":"alice","password":"password123"}'
 *
 * 2. Use the accessToken in Authorization header for all routes below.
 *    alice = admin, bob = editor, carol = viewer
 */

const express = require('express');
const router = express.Router();
const jwt = require('jsonwebtoken');
const { findUserById } = require('../shared/userStore');

const JWT_SECRET = 'access-secret-key-demo-only';

// ─── JWT Auth Middleware (reused from jwt demo) ───────────────────────────────

function requireJwt(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader?.startsWith('Bearer ')) {
    return res.status(401).json({
      error: 'Unauthorized',
      message: 'Login first at POST /jwt/login, then send Authorization: Bearer <token>',
    });
  }
  try {
    req.jwtPayload = jwt.verify(authHeader.split(' ')[1], JWT_SECRET);
    req.user = findUserById(req.jwtPayload.userId);
    next();
  } catch (e) {
    res.status(401).json({ error: 'Invalid or expired JWT' });
  }
}

// ═══════════════════════════════════════════════════════════════════════════════
// 1. ROLE-BASED ACCESS CONTROL (RBAC)
// ═══════════════════════════════════════════════════════════════════════════════
/**
 * Users are assigned roles. Each role has a fixed set of permissions.
 *
 * Role Hierarchy:
 *   admin  → can CREATE, READ, UPDATE, DELETE, MANAGE USERS
 *   editor → can CREATE, READ, UPDATE  (no delete, no user management)
 *   viewer → can READ only
 *
 * Implemented as middleware factories: requireRole('admin')
 */

const ROLE_PERMISSIONS = {
  admin:  ['create', 'read', 'update', 'delete', 'manage_users'],
  editor: ['create', 'read', 'update'],
  viewer: ['read'],
};

/**
 * Middleware factory: requireRole(allowedRoles)
 * allowedRoles can be a string or array: 'admin' or ['admin', 'editor']
 */
function requireRole(...allowedRoles) {
  return (req, res, next) => {
    const userRole = req.jwtPayload?.role;
    if (!allowedRoles.includes(userRole)) {
      return res.status(403).json({
        error: 'Forbidden',
        model: 'RBAC',
        message: `Requires role: [${allowedRoles}]. Your role: "${userRole}"`,
        yourPermissions: ROLE_PERMISSIONS[userRole] || [],
      });
    }
    next();
  };
}

// RBAC Routes
router.get('/rbac/articles', requireJwt, requireRole('admin', 'editor', 'viewer'), (req, res) => {
  res.json({
    model: 'RBAC',
    action: 'READ articles',
    message: '✅ All roles can read articles.',
    yourRole: req.jwtPayload.role,
    articles: [{ id: 1, title: 'Intro to Auth' }, { id: 2, title: 'JWT Deep Dive' }],
  });
});

router.post('/rbac/articles', requireJwt, requireRole('admin', 'editor'), (req, res) => {
  res.json({
    model: 'RBAC',
    action: 'CREATE article',
    message: '✅ Admin and Editor can create articles.',
    yourRole: req.jwtPayload.role,
    created: { id: 3, title: req.body.title || 'New Article' },
  });
});

router.delete('/rbac/articles/:id', requireJwt, requireRole('admin'), (req, res) => {
  res.json({
    model: 'RBAC',
    action: 'DELETE article',
    message: '✅ Only Admin can delete articles.',
    yourRole: req.jwtPayload.role,
    deleted: { id: req.params.id },
  });
});

router.get('/rbac/users', requireJwt, requireRole('admin'), (req, res) => {
  res.json({
    model: 'RBAC',
    action: 'MANAGE USERS',
    message: '✅ Only Admin can manage users.',
    yourRole: req.jwtPayload.role,
    users: ['alice (admin)', 'bob (editor)', 'carol (viewer)'],
  });
});

router.get('/rbac/permissions', requireJwt, (req, res) => {
  const role = req.jwtPayload.role;
  res.json({
    model: 'RBAC',
    yourRole: role,
    yourPermissions: ROLE_PERMISSIONS[role] || [],
    allRoles: ROLE_PERMISSIONS,
  });
});


// ═══════════════════════════════════════════════════════════════════════════════
// 2. ATTRIBUTE-BASED ACCESS CONTROL (ABAC)
// ═══════════════════════════════════════════════════════════════════════════════
/**
 * Access is determined by POLICIES that evaluate:
 * - User attributes (department, age, clearance level)
 * - Resource attributes (classification, owner, confidentiality)
 * - Environment conditions (time of day, location, device type)
 *
 * More flexible than RBAC but also more complex to manage.
 * Used in: AWS IAM, enterprise systems, government/healthcare.
 *
 * Example policy (from transcript):
 *   ALLOW if user.department == 'HR' AND resource.classification == 'internal'
 */

// Mock documents with resource attributes
const documents = {
  'doc-001': { id: 'doc-001', title: 'Engineering Roadmap', classification: 'internal', department: 'engineering', owner: 'user-001' },
  'doc-002': { id: 'doc-002', title: 'HR Policy 2024',       classification: 'confidential', department: 'hr',          owner: 'user-002' },
  'doc-003': { id: 'doc-003', title: 'Q4 Marketing Plan',   classification: 'internal',    department: 'marketing',   owner: 'user-003' },
  'doc-004': { id: 'doc-004', title: 'Public Blog Draft',   classification: 'public',       department: 'any',         owner: 'user-001' },
};

/**
 * ABAC Policy Engine
 * Evaluates a set of policies to determine if access is allowed.
 *
 * Returns { allowed: boolean, reason: string }
 */
function evaluateAbacPolicy(user, resource, action) {
  // Policy 1: Anyone can read public documents
  if (resource.classification === 'public' && action === 'read') {
    return { allowed: true, reason: 'Policy 1: Public documents are readable by all' };
  }

  // Policy 2: Document owner can always access their own documents
  if (resource.owner === user.id) {
    return { allowed: true, reason: 'Policy 2: Owners always have access to their own documents' };
  }

  // Policy 3: Internal documents accessible only to same department
  if (resource.classification === 'internal') {
    if (user.department === resource.department || user.role === 'admin') {
      return { allowed: true, reason: `Policy 3: Same-department access (${user.department} == ${resource.department})` };
    }
    return { allowed: false, reason: `Policy 3 DENIED: Internal doc for "${resource.department}" but your department is "${user.department}"` };
  }

  // Policy 4: Confidential documents — only HR staff or admins
  if (resource.classification === 'confidential') {
    if (user.department === 'hr' || user.role === 'admin') {
      return { allowed: true, reason: 'Policy 4: HR/Admin can access confidential documents' };
    }
    return { allowed: false, reason: 'Policy 4 DENIED: Confidential document requires HR department or admin role' };
  }

  return { allowed: false, reason: 'Default deny: No policy matched' };
}

router.get('/abac/documents', requireJwt, (req, res) => {
  // Return only documents the user can access
  const accessible = Object.values(documents).filter(doc => {
    const { allowed } = evaluateAbacPolicy(req.user, doc, 'read');
    return allowed;
  });

  res.json({
    model: 'ABAC',
    message: 'Documents you can access based on your attributes + resource attributes',
    yourAttributes: { department: req.user.department, role: req.user.role, id: req.user.id },
    accessibleDocuments: accessible,
    totalDocuments: Object.keys(documents).length,
  });
});

router.get('/abac/documents/:docId', requireJwt, (req, res) => {
  const doc = documents[req.params.docId];
  if (!doc) return res.status(404).json({ error: 'Document not found' });

  const { allowed, reason } = evaluateAbacPolicy(req.user, doc, 'read');

  if (!allowed) {
    return res.status(403).json({
      error: 'Forbidden',
      model: 'ABAC',
      policyDecision: 'DENY',
      reason,
      yourAttributes: { department: req.user.department, role: req.user.role },
      resourceAttributes: { classification: doc.classification, department: doc.department },
    });
  }

  res.json({
    model: 'ABAC',
    policyDecision: 'ALLOW',
    reason,
    document: doc,
    yourAttributes: { department: req.user.department, role: req.user.role },
  });
});

router.get('/abac/policies', requireJwt, (req, res) => {
  res.json({
    model: 'ABAC',
    policies: [
      { id: 'P1', rule: 'classification == "public" AND action == "read"', effect: 'ALLOW' },
      { id: 'P2', rule: 'user.id == resource.owner', effect: 'ALLOW' },
      { id: 'P3', rule: 'classification == "internal" AND user.department == resource.department', effect: 'ALLOW' },
      { id: 'P4', rule: 'classification == "confidential" AND (user.department == "hr" OR user.role == "admin")', effect: 'ALLOW' },
      { id: 'P5', rule: 'DEFAULT', effect: 'DENY' },
    ],
    yourAttributes: { department: req.user.department, role: req.user.role, id: req.user.id },
  });
});


// ═══════════════════════════════════════════════════════════════════════════════
// 3. ACCESS CONTROL LISTS (ACL)
// ═══════════════════════════════════════════════════════════════════════════════
/**
 * Each resource has its own explicit permission list.
 * Unlike RBAC (role → permissions) or ABAC (policy evaluation),
 * ACL directly maps: resource → { userId → permissions }.
 *
 * Example: Google Drive — each document has a list of who can access it.
 *
 * alice: owner (read, write, delete, share)
 * bob:   editor (read, write)
 * carol: viewer (read only)
 * dave:  not listed → no access
 */

// Each file has a permission list: { userId → ['read', 'write', 'delete', 'share'] }
const fileAcls = {
  'file-001': {
    name: 'Project Proposal.docx',
    permissions: {
      'user-001': ['read', 'write', 'delete', 'share'], // alice (owner)
      'user-002': ['read', 'write'],                     // bob (editor)
      'user-003': ['read'],                              // carol (viewer)
    },
  },
  'file-002': {
    name: 'Budget Spreadsheet.xlsx',
    permissions: {
      'user-001': ['read', 'write', 'delete', 'share'], // alice (owner)
      // bob and carol have NO access
    },
  },
  'file-003': {
    name: 'Team Handbook.pdf',
    permissions: {
      'user-001': ['read', 'write', 'delete', 'share'],
      'user-002': ['read'],
      'user-003': ['read'],
    },
  },
};

/**
 * ACL check: does userId have the required permission on fileId?
 */
function checkAcl(fileId, userId, requiredPermission) {
  const file = fileAcls[fileId];
  if (!file) return { allowed: false, reason: 'File not found' };

  const userPerms = file.permissions[userId] || [];
  if (userPerms.includes(requiredPermission)) {
    return { allowed: true, userPermissions: userPerms };
  }
  return {
    allowed: false,
    reason: `Your permissions on this file: [${userPerms.join(', ') || 'none'}]. Required: "${requiredPermission}"`,
    userPermissions: userPerms,
  };
}

router.get('/acl/files', requireJwt, (req, res) => {
  const userId = req.user.id;
  const accessible = Object.entries(fileAcls)
    .filter(([, file]) => file.permissions[userId]?.length > 0)
    .map(([id, file]) => ({
      fileId: id,
      name: file.name,
      yourPermissions: file.permissions[userId],
    }));

  res.json({
    model: 'ACL',
    message: 'Files you appear in the Access Control List for:',
    userId,
    yourFiles: accessible,
    note: 'Unlike RBAC, ACL is per-resource. You might have write on one file and read-only on another.',
  });
});

router.get('/acl/files/:fileId', requireJwt, (req, res) => {
  const { fileId } = req.params;
  const { allowed, reason, userPermissions } = checkAcl(fileId, req.user.id, 'read');

  if (!allowed) {
    return res.status(403).json({
      error: 'Forbidden',
      model: 'ACL',
      fileId,
      reason,
      note: 'You are not listed in the Access Control List for this file.',
    });
  }

  const file = fileAcls[fileId];
  res.json({
    model: 'ACL',
    message: '✅ ACL check passed!',
    file: { id: fileId, name: file.name },
    yourPermissions: userPermissions,
    fullAcl: file.permissions,
  });
});

router.delete('/acl/files/:fileId', requireJwt, (req, res) => {
  const { fileId } = req.params;
  const { allowed, reason, userPermissions } = checkAcl(fileId, req.user.id, 'delete');

  if (!allowed) {
    return res.status(403).json({
      error: 'Forbidden',
      model: 'ACL',
      fileId,
      reason,
    });
  }

  res.json({
    model: 'ACL',
    message: `✅ File "${fileAcls[fileId].name}" deleted — you have the "delete" permission.`,
    yourPermissions: userPermissions,
  });
});

// ─── Summary Endpoint ─────────────────────────────────────────────────────────

router.get('/compare', requireJwt, (req, res) => {
  res.json({
    message: 'Authorization Model Comparison',
    yourUser: {
      username: req.user.username,
      role: req.user.role,
      department: req.user.department,
    },
    models: {
      RBAC: {
        basis: 'User roles (admin, editor, viewer)',
        howItWorks: 'Assign a role to the user; the role defines what actions they can take across the system.',
        pros: ['Simple to understand and implement', 'Easy to audit'],
        cons: ['Not granular enough for per-resource control', 'Role explosion in complex systems'],
        example: 'GitHub repository permissions',
      },
      ABAC: {
        basis: 'User + resource + environment attributes evaluated against policies',
        howItWorks: 'Policy engine evaluates conditions: IF user.dept=="hr" AND doc.class=="confidential" THEN ALLOW',
        pros: ['Very flexible and fine-grained', 'Can combine many conditions'],
        cons: ['Complex to design and debug', 'Policy conflicts are hard to catch'],
        example: 'AWS IAM policies, healthcare record access',
      },
      ACL: {
        basis: 'Explicit permission list per resource',
        howItWorks: 'Each file/document has its own list: { userId → [permissions] }',
        pros: ['Maximum per-resource control', 'Clear and auditable per file'],
        cons: ['Hard to scale (millions of users × files)', 'No central role concept'],
        example: 'Google Drive file sharing',
      },
    },
    note: 'Real systems often COMBINE models. E.g., RBAC for coarse-grained access + ACL for per-file sharing.',
  });
});

module.exports = router;

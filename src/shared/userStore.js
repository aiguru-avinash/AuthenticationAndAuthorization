/**
 * SHARED USER STORE
 * -----------------
 * A simple in-memory store that acts as our "database" across all auth demos.
 * In production you would replace this with a real database (PostgreSQL, MongoDB, etc.)
 */

const bcrypt = require('bcrypt');

// Passwords are hashed at startup so they're always correct regardless of bcrypt version.
// In real apps you'd hash at registration time and store in a database.
const SALT_ROUNDS = 10;
const PLAIN_PASSWORD = 'password123';

// Hash synchronously at startup (fine for demo; in production hash async at registration)
const passwordHash = bcrypt.hashSync(PLAIN_PASSWORD, SALT_ROUNDS);

// Our mock user database
const users = {
  alice: {
    id: 'user-001',
    username: 'alice',
    passwordHash,
    email: 'alice@example.com',
    role: 'admin',            // for RBAC
    department: 'engineering', // for ABAC
    age: 30,
  },
  bob: {
    id: 'user-002',
    username: 'bob',
    passwordHash,
    email: 'bob@example.com',
    role: 'editor',
    department: 'hr',
    age: 25,
  },
  carol: {
    id: 'user-003',
    username: 'carol',
    passwordHash,
    email: 'carol@example.com',
    role: 'viewer',
    department: 'marketing',
    age: 28,
  },
};

/**
 * Find a user by username. Returns null if not found.
 */
function findUser(username) {
  return users[username] || null;
}

/**
 * Find a user by ID. Returns null if not found.
 */
function findUserById(id) {
  return Object.values(users).find(u => u.id === id) || null;
}

/**
 * Validate plain-text password against stored hash.
 * Returns true/false.
 */
async function validatePassword(plainPassword, hash) {
  return bcrypt.compare(plainPassword, hash);
}

/**
 * Return a safe (no password hash) version of the user object.
 */
function safeUser(user) {
  const { passwordHash, ...safe } = user;
  return safe;
}

module.exports = { findUser, findUserById, validatePassword, safeUser };

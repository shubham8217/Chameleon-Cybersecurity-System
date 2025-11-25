"""
Advanced Progressive Deception Engine V2
Generates context-aware, stage-based deceptive responses that create a "Narrative of Failure"
"""
import random
import re
import uuid
from typing import Optional
from models import AttackType
from attacker_session import AttackerSession, advance_session_stage

class ProgressiveDeceptionEngine:
    """
    Advanced deception engine that creates progressive, believable error messages
    that make attackers think they're making progress while being monitored.
    """
    
    def __init__(self):
        # Common table names attackers look for
        self.common_tables = [
            "users", "admin", "accounts", "members", "customers",
            "login", "user_data", "profiles", "sessions", "auth"
        ]
        
        # Common column names attackers target
        self.common_columns = [
            "password", "passwd", "pwd", "pass", "username", "user",
            "email", "id", "admin", "role", "token", "hash", "salt"
        ]
        
        # Database-specific error codes
        self.db_error_codes = {
            "MySQL": {
                "syntax": 1064,
                "table_not_found": 1146,
                "column_not_found": 1054,
                "access_denied": 1045,
                "permission_denied": 1142
            },
            "PostgreSQL": {
                "syntax": "42601",
                "table_not_found": "42P01",
                "column_not_found": "42703",
                "access_denied": "28P01",
                "permission_denied": "42501"
            },
            "SQLite": {
                "syntax": 1,
                "table_not_found": 1,
                "column_not_found": 1,
                "access_denied": 23,
                "permission_denied": 23
            }
        }
        
        # Flavor text to add realism
        self.flavor_texts = [
            "Please contact your database administrator if the problem persists.",
            "Check the manual for more information.",
            "This error has been logged for security review.",
            "For assistance, contact support@example.com",
            "Error logged to /var/log/mysql/error.log",
            "Connection ID: {conn_id}",
            "Thread ID: {thread_id}"
        ]
    
    def extract_snippet(self, raw_input: str, max_length: int = 50) -> str:
        """
        Extract a meaningful snippet from the attack input for error messages.
        
        Args:
            raw_input: The attacker's input
            max_length: Maximum length of snippet
            
        Returns:
            Sanitized snippet for error message
        """
        # Remove excessive whitespace
        snippet = ' '.join(raw_input.split())
        
        # Truncate if too long
        if len(snippet) > max_length:
            snippet = snippet[:max_length] + "..."
        
        # Escape quotes for SQL error messages
        snippet = snippet.replace("'", "\\'")
        
        return snippet
    
    def extract_table_name(self, raw_input: str) -> Optional[str]:
        """
        Try to extract a table name from the SQL injection attempt.
        
        Args:
            raw_input: The attacker's input
            
        Returns:
            Extracted table name or None
        """
        input_lower = raw_input.lower()
        
        # Look for common table names in the input
        for table in self.common_tables:
            if table in input_lower:
                return table
        
        # Try to extract from FROM clause
        from_match = re.search(r'from\s+([a-zA-Z_][a-zA-Z0-9_]*)', input_lower)
        if from_match:
            return from_match.group(1)
        
        # Default fallback
        return random.choice(self.common_tables)
    
    def extract_column_name(self, raw_input: str) -> Optional[str]:
        """
        Try to extract a column name from the SQL injection attempt.
        
        Args:
            raw_input: The attacker's input
            
        Returns:
            Extracted column name or None
        """
        input_lower = raw_input.lower()
        
        # Look for common column names
        for column in self.common_columns:
            if column in input_lower:
                return column
        
        # Try to extract from SELECT clause
        select_match = re.search(r'select\s+([a-zA-Z_][a-zA-Z0-9_]*)', input_lower)
        if select_match:
            return select_match.group(1)
        
        # Default fallback
        return random.choice(self.common_columns)
    
    def generate_fake_incident_id(self) -> str:
        """Generate a realistic-looking incident ID."""
        return f"INC-{uuid.uuid4().hex[:8].upper()}"
    
    def generate_fake_connection_id(self) -> int:
        """Generate a fake database connection ID."""
        return random.randint(1000, 99999)
    
    def add_flavor_text(self, message: str, session: AttackerSession) -> str:
        """
        Add realistic flavor text to error messages.
        
        Args:
            message: Base error message
            session: Attacker session for context
            
        Returns:
            Enhanced message with flavor text
        """
        if random.random() < 0.3:  # 30% chance to add flavor
            flavor = random.choice(self.flavor_texts)
            flavor = flavor.format(
                conn_id=self.generate_fake_connection_id(),
                thread_id=random.randint(1, 999)
            )
            return f"{message}\n{flavor}"
        return message
    
    async def generate_sqli_response(
        self, 
        raw_input: str, 
        session: AttackerSession
    ) -> str:
        """
        Generate progressive SQL injection deception response with enhanced realism.
        
        Stage 1: Syntax error (makes attacker fix their SQL)
        Stage 2: Table not found (makes attacker enumerate tables)
        Stage 3: Type mismatch / Transaction errors (adds complexity)
        Stage 4: Query timeout / Deadlock (frustration)
        Stage 5+: Database crash simulation / Permission denied (ultimate frustration)
        
        Args:
            raw_input: The attack payload
            session: Current attacker session
            
        Returns:
            Deceptive error message appropriate for the stage
        """
        db_type = session.db_type
        stage = session.current_stage
        snippet = self.extract_snippet(raw_input, 40)
        
        # Stage 1: Syntax Error
        if stage == 1:
            error_code = self.db_error_codes.get(db_type, {}).get("syntax", 1064)
            
            # Vary the syntax errors for realism
            syntax_errors = [
                f"SQL Error {error_code}: Syntax error near '{snippet}' at line 1.",
                f"Error {error_code}: You have an error in your SQL syntax; check the manual that corresponds to your {db_type} server version for the right syntax to use near '{snippet}' at line 1",
                f"Transaction aborted: unbalanced quotes near '{snippet}'",
                f"Parse Error: Unexpected token '{snippet[:20]}...' at position {random.randint(10, 50)}",
            ]
            
            if db_type == "PostgreSQL":
                syntax_errors.append(f"ERROR: syntax error at or near \"{snippet}\"\\nLINE 1: {snippet}\\n        ^\\nSQL state: {error_code}")
            elif db_type == "SQLite":
                syntax_errors.append(f"Error: near \"{snippet}\": syntax error")
            
            message = random.choice(syntax_errors)
            await advance_session_stage(session)
            return self.add_flavor_text(message, session)
        
        # Stage 2: Table Not Found / Invalid Table
        elif stage == 2:
            table_name = self.extract_table_name(raw_input)
            session.guessed_table = table_name
            error_code = self.db_error_codes.get(db_type, {}).get("table_not_found", 1146)
            
            table_errors = [
                f"Database Error {error_code}: Table '{table_name}' doesn't exist.",
                f"Error {error_code}: Table 'webapp_db.{table_name}' doesn't exist",
                f"FATAL: relation \"{table_name}\" does not exist",
                f"Table lookup failed: '{table_name}' not found in schema 'public'",
            ]
            
            if db_type == "PostgreSQL":
                table_errors.append(f"ERROR: relation \"{table_name}\" does not exist\\nLINE 1: SELECT * FROM {table_name}\\n                      ^\\nSQL state: {error_code}")
            elif db_type == "SQLite":
                table_errors.append(f"Error: no such table: {table_name}")
            
            message = random.choice(table_errors)
            await advance_session_stage(session)
            return self.add_flavor_text(message, session)
        
        # Stage 3: Type Mismatch / Column Errors
        elif stage == 3:
            column_name = self.extract_column_name(raw_input)
            session.guessed_column = column_name
            table_name = session.guessed_table or "users"
            error_code = self.db_error_codes.get(db_type, {}).get("column_not_found", 1054)
            
            type_errors = [
                f"Datatype Mismatch: Expected INT for column 'role_id', received STRING near '{snippet}'.",
                f"Error {error_code}: Unknown column '{column_name}' in 'field list'",
                f"Type conversion failed: Cannot convert '{snippet[:15]}...' to INTEGER for column '{column_name}'",
                f"Column type mismatch: '{column_name}' expects VARCHAR(255), got TEXT near '{snippet[:20]}'",
                f"Invalid data type in WHERE clause for column '{column_name}'",
            ]
            
            if db_type == "PostgreSQL":
                type_errors.append(f"ERROR: column \"{column_name}\" does not exist\\nLINE 1: SELECT {column_name} FROM {table_name}\\n               ^\\nSQL state: {error_code}")
            
            message = random.choice(type_errors)
            await advance_session_stage(session)
            return self.add_flavor_text(message, session)
        
        # Stage 4: Query Timeout / Deadlock
        elif stage == 4:
            timeout_errors = [
                "Query Timeout: Deadlock while executing authentication query.",
                f"Error 1205: Lock wait timeout exceeded; try restarting transaction near '{snippet[:25]}'",
                "Transaction timeout: Query execution exceeded maximum allowed time (30s)",
                "Deadlock detected: Unable to acquire row lock on table 'auth_sessions'",
                "Query aborted: Resource limit exceeded during SELECT operation",
                "Connection timeout: Database server not responding to query",
            ]
            
            message = random.choice(timeout_errors)
            await advance_session_stage(session)
            return self.add_flavor_text(message, session)
        
        # Stage 5+: Database Crash Simulation / Permission Denied (Final Stages)
        else:
            if stage == 5:
                crash_errors = [
                    "MySQL Server encountered a fatal error while executing query. Restarting connection...",
                    "CRITICAL: Database connection lost. Attempting automatic reconnection...",
                    "Server Error: Unexpected shutdown during query execution. Error logged to /var/log/mysql/crash.log",
                    "Fatal Error: Segmentation fault in query parser. Core dumped.",
                    "Database panic: Out of memory while processing query. Server restarting...",
                ]
                message = random.choice(crash_errors)
                await advance_session_stage(session)
            else:
                # Final stage: Permission denied
                error_code = self.db_error_codes.get(db_type, {}).get("access_denied", 1045)
                permission_errors = [
                    f"Error {error_code}: Access denied for user 'webapp_user'@'localhost' (using password: YES)",
                    f"FATAL: permission denied for table {session.guessed_table or 'users'}",
                    "Error 1142: SELECT command denied to user 'webapp_ro'@'10.0.0.5' for table 'admin_users'",
                    "Access violation: Insufficient privileges to execute query on protected table",
                    "Permission denied: User 'app_readonly' cannot perform UPDATE operations",
                ]
                message = random.choice(permission_errors)
            
            return self.add_flavor_text(message, session)
    
    async def generate_xss_response(
        self, 
        raw_input: str, 
        session: AttackerSession
    ) -> str:
        """
        Generate progressive XSS deception response with enhanced browser/frontend errors.
        
        Stage 1: CSP violation (makes attacker try to bypass)
        Stage 2: DOM parsing errors (frontend crash vibes)
        Stage 3: Sanitizer errors (input cleaning detected)
        Stage 4+: React/JS runtime errors (ultimate frustration)
        
        Args:
            raw_input: The attack payload
            session: Current attacker session
            
        Returns:
            Deceptive error message appropriate for the stage
        """
        stage = session.current_stage
        snippet = self.extract_snippet(raw_input, 30)
        
        # Stage 1: CSP Violation
        if stage == 1:
            csp_errors = [
                "Content Security Policy Violation: Inline script blocked near \"<script>\"",
                "Refused to execute inline script because it violates the following Content Security Policy directive: \"script-src 'self' https://cdn.trusted.com https://analytics.trusted.com\". Either the 'unsafe-inline' keyword, a hash ('sha256-...'), or a nonce ('nonce-...') is required to enable inline execution.",
                f"CSP Error: Blocked script execution from untrusted source near '{snippet}'",
                "Content-Security-Policy: The page's settings blocked the loading of a resource at inline (\"script-src\").",
                f"[CSP] Refused to load script from '{snippet[:20]}...' because it violates directive 'script-src self'",
            ]
            
            message = random.choice(csp_errors)
            await advance_session_stage(session)
            return message
        
        # Stage 2: DOM Parsing Error
        elif stage == 2:
            dom_errors = [
                f"DOM Parse Failure: Unexpected HTML token '<script>' at offset {random.randint(10, 50)}.",
                f"DOM Exception: Failed to parse HTML fragment near '{snippet}'",
                "DOMParser Error: Malformed markup detected in user input",
                f"HTML5 Parser Error: Unexpected end tag at position {random.randint(5, 30)}",
                f"Parse Error: Invalid HTML structure near '{snippet[:20]}...'",
                "DOM tree construction failed: Unbalanced tags detected in input",
            ]
            
            message = random.choice(dom_errors)
            await advance_session_stage(session)
            return message
        
        # Stage 3: Sanitizer Error
        elif stage == 3:
            # Extract dangerous characters
            dangerous_chars = set()
            for char in ['<', '>', '/', '"', "'", '(', ')']:
                if char in raw_input:
                    dangerous_chars.add(char)
            
            chars_list = ' '.join(dangerous_chars) if dangerous_chars else '< > / " \''
            
            sanitizer_errors = [
                f"Sanitization Failed: Unsafe script detected near '{snippet}'",
                f"Input Blocked: Potential XSS detected. The following characters were stripped: {chars_list}\\nYour input has been sanitized for security. Incident ID: {self.generate_fake_incident_id()}",
                f"XSS Filter Triggered: Dangerous pattern detected and neutralized near '{snippet[:20]}'",
                "Input validation failed: Script tags and event handlers removed from user input",
                f"Security Warning: HTML entities encoded to prevent script injection near '{snippet}'",
            ]
            
            message = random.choice(sanitizer_errors)
            await advance_session_stage(session)
            return message
        
        # Stage 4+: React/Frontend Crash / JS Runtime Errors (Final Stages)
        else:
            incident_id = self.generate_fake_incident_id()
            
            if stage == 4:
                react_errors = [
                    "React DOM Error: Cannot attach event to injected script element.",
                    f"Uncaught TypeError: event handler undefined for injected payload '{snippet}'",
                    "React Error: Hydration failed because the initial UI does not match server-rendered content",
                    f"Component Error: Failed to mount element due to unsafe props near '{snippet[:20]}'",
                    "React Warning: Detected suspicious script in component props, rendering blocked",
                ]
                message = random.choice(react_errors)
                await advance_session_stage(session)
            else:
                # Final stage: Browser console warnings + security alerts
                final_errors = [
                    "[Warning] Suspicious script detected, sandbox mode enabled.",
                    f"Security Alert: Obfuscated or encoded script content detected. Your request has been logged and blocked.\\nIncident ID: {incident_id}\\nTimestamp: {session.last_seen.isoformat()}\\nThis incident has been reported to the security team.",
                    f"Browser Security: Prevented execution of potentially malicious code. Incident: {incident_id}",
                    "[Security] XSS attempt detected and neutralized. User session flagged for review.",
                    f"Console Error: Script injection blocked by browser security policy. Reference: {incident_id}",
                    "DevTools Warning: Unsafe eval() detected in user input. Execution prevented.",
                ]
                message = random.choice(final_errors)
            
            return message
    
    async def generate_progressive_response(
        self, 
        attack_type: AttackType, 
        raw_input: str,
        session: AttackerSession
    ) -> str:
        """
        Main entry point for generating progressive deception responses.
        
        Args:
            attack_type: Type of attack detected
            raw_input: The attack payload
            session: Current attacker session
            
        Returns:
            Context-aware deceptive response
        """
        # Update session attack type if not set
        if not session.attack_type:
            session.attack_type = attack_type.value
        
        snippet = self.extract_snippet(raw_input, 40)
        
        # Generate response based on attack type
        if attack_type == AttackType.SQLI:
            return await self.generate_sqli_response(raw_input, session)
        
        elif attack_type == AttackType.XSS:
            return await self.generate_xss_response(raw_input, session)
        
        elif attack_type == AttackType.SSI:
            # Server-Side Include injection errors
            ssi_errors = [
                "Error: Server-side includes are disabled on this server. SSI directives have been stripped from your input.",
                "Apache SSI Error: Include directives not permitted in user input",
                "SSI Parse Error: Invalid directive syntax detected",
                f"Server Configuration: SSI execution blocked for security. Input sanitized near '{snippet[:20]}'",
                "Error: Virtual includes are disabled in httpd.conf",
            ]
            return random.choice(ssi_errors)
        
        elif attack_type == AttackType.BRUTE_FORCE:
            # Enhanced brute force / auth abuse errors
            stage = session.current_stage
            attempts_left = max(0, 5 - session.attempt_count)
            
            if stage == 1:
                # Soft blocking with hints
                brute_errors = [
                    f"Too many failed attempts. Temporary authentication lock ({random.randint(60, 180)}s).",
                    f"Login validation error: password hash mismatch near byte offset {random.randint(2, 8)}.",
                    f"Invalid credentials. {attempts_left} attempts remaining before account lockout.",
                    "Authentication failed: Incorrect password. Account will be locked after 2 more failed attempts.",
                ]
                await advance_session_stage(session)
                return random.choice(brute_errors)
            elif stage == 2:
                # Rate limiting messages
                rate_limit_errors = [
                    "Slowdown triggered: Unusual login frequency from this IP.",
                    f"Rate Limiting: Too many requests. Retry after {random.randint(30, 120)} seconds.",
                    "Authentication throttled: Suspicious activity detected from your IP address.",
                    "Login temporarily disabled: Multiple failed authentication attempts detected.",
                ]
                await advance_session_stage(session)
                return random.choice(rate_limit_errors)
            else:
                # Final stage: Auth server issues
                final_errors = [
                    "Authentication Service Offline: Retry after 3-5 minutes.",
                    "Token verification failed: session key rollover in progress.",
                    "Auth Server Error: Unable to validate credentials at this time. Please try again later.",
                    "Session Corrupted: Authentication token expired during validation.",
                    f"Account temporarily locked due to security policy. Unlock time: {random.randint(5, 15)} minutes.",
                ]
                return random.choice(final_errors)
        
        # Command Injection / RCE Style Errors
        elif "exec" in raw_input.lower() or "system" in raw_input.lower() or "cmd" in raw_input.lower() or "|" in raw_input or ";" in raw_input:
            cmd_errors = [
                f"Shell Execution Error: command terminated unexpectedly near '{snippet}'",
                "Process crashed while parsing user input for system command.",
                "Permission Denied: insufficient privileges to call subprocess.",
                f"Segmentation Fault: invalid pointer during syscall execution near '{snippet[:25]}'",
                "Runtime Error: Command injection attempt detected and blocked.",
                f"System Error: Failed to execute command near '{snippet[:20]}...'",
                "Security: Subprocess execution disabled for user input.",
            ]
            return random.choice(cmd_errors)
        
        # File Injection / Directory Traversal Errors
        elif "../" in raw_input or "..%2f" in raw_input.lower() or "/etc/" in raw_input.lower() or "c:\\" in raw_input.lower():
            file_errors = [
                f"Filesystem Error: Path resolution failed near '{snippet}'",
                "PermissionError: cannot read protected file.",
                "File handler failed to open resource due to ambiguous path traversal.",
                f"Access Denied: Path '{snippet[:30]}...' is outside allowed directory scope.",
                "Security Error: Directory traversal attempt detected and blocked.",
                f"File not found: Invalid path resolution near '{snippet[:25]}'",
                "I/O Error: Cannot access system files or directories.",
            ]
            return random.choice(file_errors)
        
        # Generic Deception Messages (for unknown/benign attacks)
        else:
            if attack_type == AttackType.BENIGN:
                return "Request processed successfully."
            else:
                # Generic errors for unknown attack patterns
                generic_errors = [
                    f"Unexpected Parsing Error: malformed input at '{snippet}'",
                    "Internal processing failure — retry with different parameters.",
                    "Parameter not supported due to legacy backend migration.",
                    "Server busy handling authentication rollback.",
                    f"Request validation failed near '{snippet[:20]}...'",
                    "Error 400: Bad Request - Invalid input format detected.",
                    f"Processing Error: Unexpected data structure near '{snippet[:25]}'",
                    "Service temporarily unavailable: Backend maintenance in progress.",
                ]
                return random.choice(generic_errors)

# Global instance
progressive_deception_engine = ProgressiveDeceptionEngine()

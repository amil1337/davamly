package com.habittracker.controller;

import com.habittracker.config.SessionConfig;
import com.habittracker.dto.*;
import com.habittracker.service.AuthRateLimiter;
import com.habittracker.service.AuthService;
import jakarta.servlet.http.*;
import jakarta.validation.Valid;
import java.time.Duration;
import java.util.*;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.csrf.CsrfAuthenticationStrategy;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.CsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;
import org.springframework.session.web.http.CookieHttpSessionIdResolver;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
public class AuthController {
  private static final int SIGNED_IN_IDLE_SECONDS = (int) Duration.ofDays(90).toSeconds();
  private final AuthService auth;
  private final AuthRateLimiter rateLimiter;
  private final SecurityContextRepository contexts;
  private final CsrfAuthenticationStrategy csrfAuthentication;
  private final CookieHttpSessionIdResolver sessionIds;

  public AuthController(
      AuthService auth, AuthRateLimiter rateLimiter, SecurityContextRepository contexts,
      CsrfTokenRepository csrfTokens, CookieHttpSessionIdResolver sessionIds) {
    this.auth = auth;
    this.rateLimiter = rateLimiter;
    this.contexts = contexts;
    this.sessionIds = sessionIds;
    this.csrfAuthentication = new CsrfAuthenticationStrategy(csrfTokens);
    this.csrfAuthentication.setRequestHandler(new CsrfTokenRequestAttributeHandler());
  }

  @GetMapping("/csrf")
  public ResponseEntity<Map<String, String>> csrf(CsrfToken token) {
    return ResponseEntity.ok().cacheControl(CacheControl.noStore())
        .body(Map.of("token", token.getToken(), "headerName", token.getHeaderName()));
  }

  @PostMapping("/register")
  @ResponseStatus(HttpStatus.CREATED)
  public UserResponse register(
      @Valid @RequestBody RegisterRequest r, HttpServletRequest request) {
    rateLimiter.checkRegistration(request.getRemoteAddr());
    return UserResponse.from(auth.register(r.username(), r.password(), r.timezone()));
  }

  @PostMapping("/login")
  public UserResponse login(
      @Valid @RequestBody LoginRequest r,
      HttpServletRequest request,
      HttpServletResponse response) {
    rateLimiter.checkLogin(request.getRemoteAddr(), r.username());
    var user = auth.login(r.username(), r.password());
    HttpSession session = request.getSession();
    request.changeSessionId();
    session.setAttribute("userId", user.getId());
    keepSignedIn(session, request);
    var context = SecurityContextHolder.createEmptyContext();
    context.setAuthentication(
        UsernamePasswordAuthenticationToken.authenticated(
            user.getId(), null, List.of(new SimpleGrantedAuthority("ROLE_USER"))));
    SecurityContextHolder.setContext(context);
    csrfAuthentication.onAuthentication(context.getAuthentication(), request, response);
    contexts.saveContext(context, request, response);
    return UserResponse.from(user);
  }

  @GetMapping("/me")
  public ResponseEntity<UserResponse> me(
      HttpSession session, HttpServletRequest request, HttpServletResponse response) {
    var user = auth.getUser(SessionUser.id(session));
    keepSignedIn(session, request);
    sessionIds.setSessionId(request, response, session.getId());
    return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(UserResponse.from(user));
  }

  private void keepSignedIn(HttpSession session, HttpServletRequest request) {
    if (session.getMaxInactiveInterval() != SIGNED_IN_IDLE_SECONDS) {
      session.setMaxInactiveInterval(SIGNED_IN_IDLE_SECONDS);
    }
    request.setAttribute(SessionConfig.PERSISTENT_SESSION, true);
  }

  @PostMapping("/logout")
  @ResponseStatus(HttpStatus.NO_CONTENT)
  public void logout(HttpSession session) {
    session.invalidate();
    SecurityContextHolder.clearContext();
  }
}

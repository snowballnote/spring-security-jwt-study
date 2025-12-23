package com.test.jwtMybatis.filter;

import java.io.IOException;

import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import com.test.jwtMybatis.JWTUtil;
import com.test.jwtMybatis.dto.CustomUserDetails;
import com.test.jwtMybatis.entity.User;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

//JWT 인증 필터
//- 로그인 이후의 모든 요청마다 실행됨
//- Authorization 헤더에 담긴 JWT를 검사
//- 유효한 토큰이면 SecurityContext에 인증 정보 등록
public class JWTRequestFilter extends OncePerRequestFilter {

 // JWT 토큰 생성/검증을 담당하는 유틸 클래스
 private final JWTUtil jwtUtil;

 // 생성자 주입
 public JWTRequestFilter(JWTUtil jwtUtil) {
     this.jwtUtil = jwtUtil;
 }

 // ================================
 // 요청이 들어올 때마다 딱 한 번 실행되는 메서드
 // ================================
 @Override
 protected void doFilterInternal(
         HttpServletRequest request,
         HttpServletResponse response,
         FilterChain filterChain)
         throws ServletException, IOException {

     // 1. 요청 헤더에서 Authorization 값 추출
     // 예: "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9..."
     String authorization = request.getHeader("Authorization");

     // 2. Authorization 헤더가 없거나
     //    Bearer 토큰 형식이 아니면 인증 시도하지 않음
     if (authorization == null || !authorization.startsWith("Bearer ")) {
         // 인증 정보 없이 다음 필터로 넘김
         filterChain.doFilter(request, response);
         return;
     }

     // 3. "Bearer " 제거 후 실제 JWT 토큰 문자열만 추출
     String token = authorization.split(" ")[1];

     // 4. 토큰 만료 여부 확인
     // 만료된 토큰이면 인증 처리하지 않고 다음 필터로 이동
     if (jwtUtil.isExpired(token)) {
         filterChain.doFilter(request, response);
         return;
     }

     // 5. 토큰에서 사용자 정보 추출
     // JWT 발급 시 저장했던 username, role 값
     String username = jwtUtil.getUsername(token);
     String role = jwtUtil.getRole(token);

     // 6. 토큰 정보로 User 객체 생성
     // 실제 DB 조회는 하지 않음
     // 패스워드는 인증에 필요 없으므로 빈 값 사용
     User user = new User();
     user.setUsername(username);
     user.setPassword("");
     user.setRole(role);

     // 7. User를 Spring Security가 이해할 수 있는 형태로 변환
     // CustomUserDetails는 UserDetails 구현체
     CustomUserDetails customUserDetails = new CustomUserDetails(user);

     // 8. Spring Security 인증 토큰 생성
     // - principal : 인증된 사용자 정보
     // - credentials : 필요 없음 (null)
     // - authorities : 사용자 권한
     Authentication authToken =
             new UsernamePasswordAuthenticationToken(
                     customUserDetails,
                     null,
                     customUserDetails.getAuthorities()
             );

     // 9. SecurityContext에 인증 정보 저장
     // 이 시점부터 Spring Security는
     // "로그인된 사용자"로 인식함
     SecurityContextHolder
             .getContext()
             .setAuthentication(authToken);

     // 10. 다음 필터 또는 Controller로 요청 전달
     filterChain.doFilter(request, response);
 }
}

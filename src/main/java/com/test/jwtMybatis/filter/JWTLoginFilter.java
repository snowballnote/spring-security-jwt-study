package com.test.jwtMybatis.filter;

import java.io.IOException;
import java.util.Collection;
import java.util.Iterator;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

import com.test.jwtMybatis.JWTUtil;
import com.test.jwtMybatis.dto.CustomUserDetails;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

// JWT 로그인 전용 필터
//- 아이디/비밀번호 로그인 처리
//- 로그인 성공 시 JWT 토큰 발급 담당
public class JWTLoginFilter extends UsernamePasswordAuthenticationFilter {

	// JWT 토큰을 생성하고 해석하는 유틸 클래스
	private final JWTUtil jwtUtil;

	// 아이디/비밀번호 인증을 수행하는 인증 관리자
	private final AuthenticationManager authenticationManager;

	// 생성자
	// - SecurityConfig에서 AuthenticationManager와 JWTUtil을 주입받음
	public JWTLoginFilter(AuthenticationManager authenticationManager, JWTUtil jwtUtil) {
		this.authenticationManager = authenticationManager;
		this.jwtUtil = jwtUtil;
	}

	// ================================
	// 1. 로그인 시도 시 실행되는 메서드
	// ================================
	@Override
	public Authentication attemptAuthentication(
			HttpServletRequest request,
			HttpServletResponse response)
			throws org.springframework.security.core.AuthenticationException {

		// 로그인 요청에서 username 파라미터 추출
		// request.getParameter("username")과 동일
		String username = obtainUsername(request);

		// 로그인 요청에서 password 파라미터 추출
		String password = obtainPassword(request);

		// 확인용 로그
		System.out.println(username + " / " + password);

		// 아직 인증되지 않은 로그인 토큰 생성
		// - 아이디와 비밀번호만 포함
		UsernamePasswordAuthenticationToken authToken =
				new UsernamePasswordAuthenticationToken(username, password, null);

		// AuthenticationManager에게 인증 위임
		// - 내부에서 UserDetailsService 호출
		// - 비밀번호 비교 및 계정 상태 검증 수행
		return authenticationManager.authenticate(authToken);
	}

	// ================================
	// 2. 로그인 성공 시 실행되는 메서드
	// ================================
	@Override
	protected void successfulAuthentication(
			HttpServletRequest request,
			HttpServletResponse response,
			FilterChain chain,
			Authentication authResult)
			throws IOException, ServletException {

		System.out.println("로그인 성공");

		// 인증에 성공한 사용자 정보(UserDetails) 추출
		CustomUserDetails customUserDetails =
				(CustomUserDetails) authResult.getPrincipal();

		// 사용자 아이디
		String username = customUserDetails.getUsername();

		// 사용자 권한 정보 조회
		Collection<? extends GrantedAuthority> authorities =
				authResult.getAuthorities();

		// 권한이 하나라고 가정하고 첫 번째 권한 사용
		Iterator<? extends GrantedAuthority> iterator = authorities.iterator();
		GrantedAuthority authority = iterator.next();
		String role = authority.getAuthority();

		// 사용자 정보(username, role)를 이용해 JWT 토큰 생성
		String token = jwtUtil.createJwt(username, role);

		// 생성된 JWT 토큰을 응답 헤더에 담아 클라이언트에 전달
		// 이후 요청부터는 Authorization 헤더에 이 토큰을 포함하여 요청
		response.addHeader("Authorization", "Bearer " + token);
	}

	// ================================
	// 3. 로그인 실패 시 실행되는 메서드
	// ================================
	@Override
	protected void unsuccessfulAuthentication(
			HttpServletRequest request,
			HttpServletResponse response,
			org.springframework.security.core.AuthenticationException failed)
			throws IOException, ServletException {

		System.out.println("로그인 실패");

		// 인증 실패 시 401 Unauthorized 응답
		response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
	}
}

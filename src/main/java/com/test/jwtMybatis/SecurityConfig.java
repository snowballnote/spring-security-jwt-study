package com.test.jwtMybatis;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

import com.test.jwtMybatis.filter.JWTLoginFilter;
import com.test.jwtMybatis.filter.JWTRequestFilter;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

	// JWTLoginFilter에서 JWT 토큰 생성을 위해 필요
	// JWTUtil을 SecurityConfig에서 주입받아 필터 생성 시 전달
	private final JWTUtil jwtUtil;

	// AuthenticationManager를 생성하기 위해 필요한 설정 객체
	// Spring Security 내부 인증 설정 정보를 가지고 있음
	private final AuthenticationConfiguration authenticationConfiguration;

	// 생성자 주입
	// Spring이 AuthenticationConfiguration과 JWTUtil을 자동으로 주입
	public SecurityConfig(AuthenticationConfiguration authenticationConfiguration,
						  JWTUtil jwtUtil) {
		this.authenticationConfiguration = authenticationConfiguration;
		this.jwtUtil = jwtUtil;
	}

	// ================================
	// 1. AuthenticationManager Bean 등록
	// ================================
	@Bean
	public AuthenticationManager authenticationManager(
			AuthenticationConfiguration configuration) throws Exception {

		// Spring Security 내부에 이미 구성된
		// AuthenticationManager를 꺼내서 Bean으로 등록
		return configuration.getAuthenticationManager();
	}

	// ================================
	// 2. Security Filter Chain 설정
	// ================================
	@Bean
	public SecurityFilterChain filterChain(HttpSecurity httpSecurity) throws Exception {

		// CSRF 보호 비활성화
		// - 세션/쿠키 기반 보안을 위한 기능
		// - JWT + STATELESS 구조에서는 사용하지 않음
		httpSecurity.csrf(configurer -> configurer.disable());

		// 기본 form 로그인 비활성화
		// - Spring Security 기본 로그인 페이지 및 필터 사용 안 함
		// - JWT 로그인 필터를 직접 사용하기 위함
		httpSecurity.formLogin(configurer -> configurer.disable());

		// HTTP Basic 인증 비활성화
		// - 브라우저 기본 인증 팝업 방식
		// - JWT 인증 구조에서는 필요 없음
		httpSecurity.httpBasic(configurer -> configurer.disable());

		// ================================
		// 3. URL별 접근 권한 설정
		// ================================
		httpSecurity.authorizeHttpRequests(matcherRegistry ->
				matcherRegistry
					// 인증 없이 접근 가능한 경로
					.requestMatchers("/login", "/", "/addUser").permitAll()

					// ADMIN 권한을 가진 사용자만 접근 가능
					// hasRole("ADMIN")은 실제 권한 값이 "ROLE_ADMIN"일 때 매칭됨
					.requestMatchers("/admin").hasRole("ADMIN")

					// 위 조건에 해당하지 않는 모든 요청은 인증 필요
					.anyRequest().authenticated()
		);
		// JWT 토큰을 검증하는 필터 등록
		// - 로그인 요청이 아닌 모든 요청에서 먼저 실행됨
		// - Authorization 헤더에 JWT가 있으면 인증 처리
		// - JWTLoginFilter(로그인 필터)보다 먼저 실행되어야 함
		httpSecurity.addFilterBefore(
				new JWTRequestFilter(jwtUtil),
				JWTLoginFilter.class
		);
		
		// ================================
		// 4. JWT 로그인 필터 등록
		// ================================
		httpSecurity.addFilterAt(
				// 직접 만든 JWTLoginFilter를
				// 기존 UsernamePasswordAuthenticationFilter 위치에 등록
				new JWTLoginFilter(authenticationManager(authenticationConfiguration), jwtUtil),
				UsernamePasswordAuthenticationFilter.class
		);

		// ================================
		// 5. 세션 관리 설정
		// ================================
		httpSecurity.sessionManagement(configurer ->
				// 서버가 로그인 상태를 저장하지 않도록 설정
				// 요청마다 JWT 토큰으로 인증 여부 판단
				configurer.sessionCreationPolicy(SessionCreationPolicy.STATELESS)
		);

		// 위에서 설정한 보안 규칙을 하나의 필터 체인으로 생성
		return httpSecurity.build();
	}

	// ================================
	// 6. 비밀번호 암호화 Bean 등록
	// ================================
	@Bean
	public BCryptPasswordEncoder bCryptPasswordEncoder() {
		// 회원가입 시 비밀번호 암호화
		// 로그인 시 입력 비밀번호와 DB 비밀번호 비교에 사용
		return new BCryptPasswordEncoder();
	}
}
/*
[클라이언트 요청]
        ↓
1. SecurityFilterChain 진입
        ↓
2. CSRF 검사
   → 현재 disable 상태이므로 바로 통과
        ↓
3. 인증 필터 단계
   ├─ 로그인 요청(/login)
   │    → JWTRequestFilter 실행
   │       → Authorization 헤더 없음
   │       → 그냥 통과
   │
   │    → JWTLoginFilter 실행
   │       → 아이디/비밀번호 추출
   │       → AuthenticationManager에게 인증 위임
   │       → 인증 성공 시 JWT 토큰 발급
   │       → 응답 헤더에 JWT 담아서 반환
   │
   └─ 일반 요청(그 외 URL)
        → JWTRequestFilter 실행
           → Authorization 헤더에서 JWT 추출
           → 토큰 유효성 검사
           → SecurityContext에 인증 정보 저장
        → JWTLoginFilter는 실질적으로 동작하지 않음
        ↓
4. 인가(권한) 검사
   → permitAll : 바로 통과
   → hasRole : 권한 확인
   → authenticated : 인증 여부 확인
        ↓
5. 세션 정책 확인
   → STATELESS
   → 서버는 로그인 상태를 저장하지 않음
        ↓
6. Controller로 요청 전달
*/

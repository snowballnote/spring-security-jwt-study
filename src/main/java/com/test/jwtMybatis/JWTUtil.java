package com.test.jwtMybatis;

import java.nio.charset.StandardCharsets;
import java.util.Date;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.stereotype.Component;

import io.jsonwebtoken.Jwts;

// JWT 토큰을 만들고, 읽고, 검사하는 도구 클래스
// - 로그인 성공 시 토큰 생성
// - 이후 요청에서 토큰 해석 + 검증에 사용
// JWT 라이브러리 버전마다 사용법이 다르므로 버전에 맞게 작성됨 (0.12.x)
@Component
public class JWTUtil {

	// JWT 서명에 사용하는 비밀 열쇠
	// - 이 키로 "우리 서버가 만든 토큰인지" 확인함
	private SecretKey secretKey;

	// 1. 비밀 키 생성자
	public JWTUtil() {

		// 실제 서비스에서는
		// - 이 문자열을 소스 코드에 직접 쓰면 안 됨
		// - application.properties / yml에서 불러오는 게 정석
		//
		// 키 길이는 최소 256비트(32바이트) 이상이어야 함
		// - HS256 알고리즘 요구사항
		String strKey = "goodee-academy-0123456789-GOODEE-ACADEMY";

		// 문자열 → 바이트 배열 → SecretKey 객체로 변환
		// 이 키로 JWT를 서명(sign)하고 검증(verify)함
		secretKey = new SecretKeySpec(
				strKey.getBytes(StandardCharsets.UTF_8),
				Jwts.SIG.HS256.key().build().getAlgorithm()
		);
	}

	// 2. JWT에서 username 꺼내기
	public String getUsername(String token) {

		// 토큰을 열어서
		// - 서명이 맞는지(secretKey로 검증)
		// - payload 안의 "username" 값을 꺼냄
		return Jwts.parser()
				.verifyWith(secretKey)
				.build()
				.parseSignedClaims(token)
				.getPayload()
				.get("username", String.class);
	}

	// 3. JWT에서 role 꺼내기
	public String getRole(String token) {

		// payload 안에 저장된 권한 정보 반환
		// 예: ROLE_ADMIN, ROLE_USER
		return Jwts.parser()
				.verifyWith(secretKey)
				.build()
				.parseSignedClaims(token)
				.getPayload()
				.get("role", String.class);
	}

	// 4. JWT 만료 여부 확인
	public Boolean isExpired(String token) {

		// 토큰에 들어있는 만료 시간(expiration)이
		// 현재 시간보다 이전이면 → 만료됨(true)
		return Jwts.parser()
				.verifyWith(secretKey)
				.build()
				.parseSignedClaims(token)
				.getPayload()
				.getExpiration()
				.before(new Date());
	}

	// 5. JWT 생성 (로그인 성공 시 사용)
	public String createJwt(String username, String role) {

		// JWT 구성 요소
		// - claim: 토큰에 담을 정보 (username, role)
		// - issuedAt: 토큰 발급 시간
		// - expiration: 토큰 만료 시간
		// - signWith: 비밀 키로 서명
		return Jwts.builder()

				// 토큰에 담을 정보 (개인정보 x)
				.claim("username", username)
				.claim("role", role)

				// 토큰 발급 시간
				.issuedAt(new Date(System.currentTimeMillis()))

				// 토큰 만료 시간
				// 10분 후 만료
				.expiration(new Date(System.currentTimeMillis() + 10 * 60 * 1000))

				// 우리 서버의 비밀 키로 서명
				.signWith(secretKey)

				// 최종 JWT 문자열 생성
				.compact();
	}
}
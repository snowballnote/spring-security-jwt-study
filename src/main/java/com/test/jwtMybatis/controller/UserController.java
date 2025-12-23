package com.test.jwtMybatis.controller;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import com.test.jwtMybatis.dto.UserAddForm;
import com.test.jwtMybatis.dto.UserAddForm;
import com.test.jwtMybatis.service.UserService;

@RestController
public class UserController {
	// 회원가입 비즈니스 로직을 담당하는 Service
	private final UserService userService;
	
	// 생성자 주입
	public UserController(UserService userService) {
		this.userService = userService;
	}
	
	// 회원가입 요철 처리
	// POST /addUser
	@PostMapping("/addUser")
	public String addUser(UserAddForm userAddForm) {
		// 요청으로 넘어온 username 확인
		System.out.println(userAddForm.getUsername());
		
		// 실제 회원가입 처리
		userService.joinProcess(userAddForm);
		
		// 문자열 그대로 HTTP 응답 바다로 반환
		return "회원가입성공";
	}
}
/*
[POST /addUser]
Content-Type: application/x-www-form-urlencoded

username=user1&password=1234
        ↓
Spring MVC
        ↓
UserAddForm 객체 자동 바인딩
        ↓
UserController.addUser()
        ↓
UserService.joinProcess()
        ↓
DB 저장
        ↓
"회원가입성공" 응답 (200 OK)
*/
